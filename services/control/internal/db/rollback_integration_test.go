//go:build integration

package db

import (
	"bytes"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jackc/pgx/v5"
)

// ROLLBACK: a joint rollback of the main DB AND the ledger (the DATA-04 known
// limitation) is detected once a newer signed checkpoint exists in WORM.
// Local simulation: RustFS Object Lock (COMPLIANCE) + a DEV Ed25519 signer.
func TestRollbackAnchor(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	if _, err := l.rec.Run(ctx); err != nil {
		t.Fatal(err)
	}
	ep, ak, sk := os.Getenv("BLACKBOX_TEST_S3_ENDPOINT"), os.Getenv("BLACKBOX_TEST_S3_ACCESS_KEY"), os.Getenv("BLACKBOX_TEST_S3_SECRET_KEY")
	if ep == "" || ak == "" || sk == "" {
		t.Fatal("BLACKBOX_TEST_S3_* not set (real object storage required; never skipped silently)")
	}
	s3c := s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(ep), UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(ak, sk, "")})
	bucket := "bb-anchor-" + randHex(6)
	if _, err := s3c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &bucket, ObjectLockEnabledForBucket: aws.Bool(true)}); err != nil {
		t.Fatal(err)
	}
	worm := checkpoint.S3{Client: s3c, Bucket: bucket}
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	dev, _ := checkpoint.NewDevEd25519(seed)

	type anchored struct {
		w   *checkpoint.Writer
		an  *checkpoint.Anchor
		app Lifecycle
		rec Reconciler
	}
	mk := func(prefix string, store checkpoint.WORM, pub any) anchored {
		w := &checkpoint.Writer{WORM: store, Signer: dev, Pub: dev.Public(), Ledger: l.ledger, LedgerID: l.ledgerID, Prefix: prefix,
			Retain: time.Hour, ReaderMaxAge: time.Minute, Bootstrap: true}
		an := &checkpoint.Anchor{WORM: store, Pub: pub, LedgerID: l.ledgerID, Prefix: prefix, Ledger: checkpoint.HashChain{Pool: l.ledger.Pool},
			MaxAge: time.Minute, MaxSkew: 5 * time.Second, Refresh: time.Nanosecond, Timeout: 3 * time.Second}
		app, rec := l.app, l.rec
		app.Anchor, rec.Anchor = an, an
		app.DisableAnchor, rec.DisableAnchor = false, false
		return anchored{w, an, app, rec}
	}
	grantOf := func(asset string) (g string) {
		l.query(t, a.id, []any{&g}, `SELECT id::text FROM bb.grants WHERE asset_id=$1`, asset)
		return
	}
	// jointSnapshot copies BOTH databases now; the returned func swaps the copies
	// in (the live ones are renamed away). The running pools reconnect unaware.
	jointSnapshot := func(sfx string) func() {
		for _, src := range []string{l.dbName, l.ledgerDB} {
			mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='%s' AND pid<>pg_backend_pid()`, src))
			mustExec(t, l.super, fmt.Sprintf(`CREATE DATABASE %s%s TEMPLATE %s`, src, sfx, src))
		}
		l.resetPools()
		t.Cleanup(func() {
			for _, d := range []string{l.dbName, l.ledgerDB} {
				_, _ = l.super.Exec(ctx, "DROP DATABASE IF EXISTS "+d+sfx+" WITH (FORCE)")
				_, _ = l.super.Exec(ctx, "DROP DATABASE IF EXISTS "+d+sfx+"_rolled WITH (FORCE)")
			}
		})
		return func() {
			for _, live := range []string{l.dbName, l.ledgerDB} {
				mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname IN ('%s','%s%s') AND pid<>pg_backend_pid()`, live, live, sfx))
				mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s%s_rolled`, live, live, sfx))
				mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s%s RENAME TO %s`, live, sfx, live))
			}
			l.resetPools()
		}
	}
	// boot approves the current ledger head for a first checkpoint (Bootstrap is
	// a one-time human action after inspecting the ledger).
	boot := func(w *checkpoint.Writer) *checkpoint.Writer {
		var h []byte
		err := l.ledger.Pool.QueryRow(ctx, `SELECT hash FROM entries ORDER BY seq DESC LIMIT 1`).Scan(&h)
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		w.BootstrapHead = h
		return w
	}
	head := func() int64 {
		var h int64
		if err := l.ledger.Pool.QueryRow(ctx, `SELECT coalesce(max(seq), 0) FROM entries`).Scan(&h); err != nil {
			t.Fatal(err)
		}
		return h
	}

	t.Run("joint rollback of DB+ledger is DETECTED when a newer checkpoint exists", func(t *testing.T) {
		x := mk("j1/", worm, dev.Public())
		asset, _, _ := l.newAsset(t, a, 0)
		g := grantOf(asset)
		if _, err := boot(x.w).Write(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, err := x.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); !ok || err != nil {
			t.Fatalf("baseline: %v %v", ok, err)
		}
		rollback := jointSnapshot("_j1")

		// The revocation reaches WORM through the append hook (Notify → Run).
		rctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); x.w.Run(rctx, time.Hour, func(err error) { t.Log("writer:", err) }) }()
		x.app.Notify = x.w.Notify
		if _, err := x.app.RevokeGrant(ctx, a.id, g); err != nil {
			t.Fatal(err)
		}
		revSeq := head()
		deadline := time.Now().Add(10 * time.Second)
		for {
			c, err := x.an.Latest(ctx)
			if err == nil && c.Seq >= revSeq {
				t.Logf("revocation seq %d anchored by checkpoint counter %d", revSeq, c.Counter)
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("revocation not anchored within 10 s: %+v %v", c, err)
			}
			time.Sleep(20 * time.Millisecond)
		}
		stop()
		<-done
		if ok, _ := x.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); ok {
			t.Fatal("revocation not effective")
		}

		rollback()
		// Control: without the anchor, the DATA-04 limitation reproduces.
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatalf("consistent joint rollback must pass the anchor-less reconcile: %v", err)
		}
		if ok, err := l.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); !ok || err != nil {
			t.Fatalf("setup: anchor-less decision should (wrongly) allow after joint rollback: %v %v", ok, err)
		}
		t.Logf("without anchor: ALLOW (resurrected); ledger head now %d < anchored %d", head(), revSeq)

		ok, err := x.app.AccessAllowed(ctx, a.id, asset, a.mem, "view")
		if ok {
			t.Fatal("RESURRECTED: joint rollback of DB+ledger released a key despite a newer checkpoint")
		}
		if !errors.Is(err, ErrAuthzPending) || !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("deny for the wrong reason: %v", err)
		}
		t.Logf("with anchor: DENY (%v)", err)

		// The writer must not launder the rollback by checkpointing the old head,
		// and a fresh process (no cached checkpoint) must still deny.
		if _, err := x.w.Write(ctx); !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("writer signed a rolled-back ledger: %v", err)
		}
		fresh := mk("j1/", worm, dev.Public())
		if ok, err := fresh.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); ok || !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("fresh process after a refused writer: allowed=%v err=%v", ok, err)
		}

		if _, err := x.rec.Run(ctx); !errors.Is(err, ErrAnchor) || !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("anchored reconcile must refuse: %v", err)
		}
		if ok, _ := l.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); ok {
			t.Fatal("refused reconcile did not close decisions")
		}

		// The attacker cannot remove the checkpoint that proves the rollback.
		name, _, err := worm.First(ctx, "j1/")
		if err != nil {
			t.Fatal(err)
		}
		vs, err := s3c.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &bucket, Prefix: &name})
		if err != nil || len(vs.Versions) != 1 {
			t.Fatal(vs, err)
		}
		_, err = s3c.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: &bucket, Key: &name, VersionId: vs.Versions[0].VersionId, BypassGovernanceRetention: aws.Bool(true)})
		if err == nil {
			t.Fatal("newest checkpoint deleted from WORM")
		}
		t.Logf("deleting the newest checkpoint: %v", err)

		// Forked ledger: the attacker re-extends the rolled-back ledger past the
		// checkpointed seq. head ≥ seq, but the entry there is a different one.
		for head() < revSeq+1 {
			if _, err := l.ledger.Append(ctx, a.id, ledger.AssetHold, asset, "on"); err != nil {
				t.Fatal(err)
			}
		}
		if _, err := l.rec.Run(ctx); err != nil { // reopen the DB, anchor-less
			t.Fatal(err)
		}
		ok, err = x.app.AccessAllowed(ctx, a.id, asset, a.mem, "view")
		if ok || !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("forked ledger past the checkpoint: allowed=%v err=%v", ok, err)
		}
		t.Logf("forked ledger (head %d ≥ checkpoint seq): DENY (%v)", head(), err)
	})

	t.Run("checkpoint not verifiable or WORM unreachable → deny", func(t *testing.T) {
		asset, _, _ := l.newAsset(t, a, 0)
		other, _ := checkpoint.NewDevEd25519(make([]byte, 32))
		forged := mk("forged/", worm, other.Public()) // checkpoints verify against a different pinned key
		if _, err := boot(forged.w).Write(ctx); err != nil {
			t.Fatal(err)
		}
		down := checkpoint.S3{Client: s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String("http://127.0.0.1:1"), UsePathStyle: true,
			Credentials: credentials.NewStaticCredentialsProvider(ak, sk, ""), RetryMaxAttempts: 1}), Bucket: bucket}
		for name, x := range map[string]anchored{"forged": forged, "unreachable": mk("j1/", down, dev.Public()), "empty": mk("none/", worm, dev.Public())} {
			if ok, err := x.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); ok || !errors.Is(err, ErrAuthzPending) {
				t.Errorf("%s: allowed=%v err=%v", name, ok, err)
			} else {
				t.Logf("%s: DENY (%v)", name, err)
			}
		}
	})

	// The documented window: a revocation recorded AFTER the newest checkpoint,
	// followed by a joint rollback, is not detectable by any checkpoint.
	t.Run("RESIDUAL WINDOW: revocation after the newest checkpoint is resurrected", func(t *testing.T) {
		x := mk("j2/", worm, dev.Public())
		asset, _, _ := l.newAsset(t, a, 0)
		g := grantOf(asset)
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
		if _, err := boot(x.w).Write(ctx); err != nil {
			t.Fatal(err)
		}
		rollback := jointSnapshot("_j2")
		if _, err := l.app.RevokeGrant(ctx, a.id, g); err != nil { // no checkpoint after this
			t.Fatal(err)
		}
		rollback()
		if _, err := x.rec.Run(ctx); err != nil {
			t.Fatalf("rollback to after the newest checkpoint is indistinguishable: %v", err)
		}
		if ok, err := x.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); !ok || err != nil {
			t.Fatalf("window no longer reproduces — update rollback-resistance.md: %v %v", ok, err)
		}
		t.Log("RESIDUAL reproduced: revocation inside the checkpoint window resurrected by a joint rollback")
	})

	// Review M1: decisions and reconciles running while appends and
	// checkpoints happen must never report a rollback.
	t.Run("M1 concurrent appends + checkpoints: no false rollback alarm", func(t *testing.T) {
		x := mk("m1/", worm, dev.Public())
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
		target, _, _ := l.newAsset(t, a, 0)
		busy, _, _ := l.newAsset(t, a, 0)
		if _, err := boot(x.w).Write(ctx); err != nil {
			t.Fatal(err)
		}
		x.app.Notify = x.w.Notify
		rctx, stop := context.WithCancel(ctx)
		var wg sync.WaitGroup
		var alarms, decisions, reconciles, appends atomic.Int64
		var first atomic.Value
		alarm := func(err error) {
			if errors.Is(err, checkpoint.ErrRolledBack) || errors.Is(err, ErrAnchor) {
				if alarms.Add(1) == 1 {
					first.Store(err.Error())
				}
			}
		}
		wg.Add(1)
		go func() { defer wg.Done(); x.w.Run(rctx, 5*time.Millisecond, nil) }()
		wg.Add(1)
		go func() {
			defer wg.Done()
			for on := true; rctx.Err() == nil; on = !on {
				if _, err := x.app.SetLegalHold(ctx, a.id, busy, on); err == nil {
					appends.Add(1)
				}
			}
		}()
		for range 4 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for rctx.Err() == nil {
					ok, err := x.app.AccessAllowed(ctx, a.id, target, a.mem, "view")
					alarm(err)
					if err == nil && ok {
						decisions.Add(1)
					}
				}
			}()
		}
		wg.Add(1)
		go func() {
			defer wg.Done()
			for rctx.Err() == nil {
				_, err := x.rec.Run(ctx)
				alarm(err)
				if err == nil {
					reconciles.Add(1)
				}
			}
		}()
		for deadline := time.Now().Add(20 * time.Second); time.Now().Before(deadline); time.Sleep(100 * time.Millisecond) {
			if appends.Load() >= 20 && decisions.Load() >= 20 && reconciles.Load() >= 5 {
				break // enough concurrent activity even on a loaded machine
			}
		}
		stop()
		wg.Wait()
		_ = x.an.Sync(ctx)
		c, _ := x.an.Latest(ctx)
		t.Logf("%d appends, %d checkpoints, %d allowed decisions, %d reconciles, %d false alarms", appends.Load(), c.Counter, decisions.Load(), reconciles.Load(), alarms.Load())
		if alarms.Load() != 0 {
			t.Fatalf("%d false rollback alarms, first: %v", alarms.Load(), first.Load())
		}
		if appends.Load() < 10 || decisions.Load() < 10 || c.Counter < 5 {
			t.Fatal("not enough concurrent activity to mean anything")
		}
	})

	// Review M1, deterministic: a checkpoint covering a NEW entry lands between
	// reading the ledger head and the anchor check (what concurrent
	// appends + Notify do). The snapshot was taken before the head read, so
	// this is not a rollback.
	t.Run("M1 deterministic: checkpoint newer than the head just read is not a rollback", func(t *testing.T) {
		x := mk("m1d/", worm, dev.Public())
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
		asset, _, _ := l.newAsset(t, a, 0)
		if _, err := boot(x.w).Write(ctx); err != nil {
			t.Fatal(err)
		}
		race := func() {
			if _, err := l.ledger.Append(ctx, a.id, ledger.AssetHold, asset, "on"); err != nil {
				t.Error(err)
			}
			if _, err := x.w.Write(ctx); err != nil {
				t.Error(err)
			}
			if err := x.an.Sync(ctx); err != nil { // the anchor has picked up the newer checkpoint
				t.Error(err)
			}
		}
		lc := x.app
		lc.afterHeadRead = race
		if ok, err := lc.AccessAllowed(ctx, a.id, asset, a.mem, "view"); !ok || err != nil {
			t.Fatalf("decision: false rollback alarm: allowed=%v err=%v", ok, err)
		}
		rc := x.rec
		rc.afterHeadRead = race
		if _, err := rc.Run(ctx); err != nil {
			t.Fatalf("reconcile: false rollback alarm: %v", err)
		}
	})

	t.Run("N5 a burst of appends coalesces into at most one write in flight + one pending", func(t *testing.T) {
		x := mk("n5/", worm, dev.Public())
		if _, err := boot(x.w).Write(ctx); err != nil {
			t.Fatal(err)
		}
		rctx, stop := context.WithCancel(ctx)
		done := make(chan struct{})
		go func() { defer close(done); x.w.Run(rctx, time.Hour, nil) }() // writes once at start
		for range 200 {
			x.w.Notify()
		}
		time.Sleep(time.Second)
		stop()
		<-done
		if err := x.an.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		c, err := x.an.Latest(ctx)
		if err != nil || c.Counter > 4 {
			t.Fatalf("200 notifications produced %d checkpoints (want ≤ 4: bootstrap, Run start, one in flight, one pending): %v", c.Counter, err)
		}
		t.Logf("200 notifications → %d checkpoints in total", c.Counter)
	})

	t.Run("M2/L1/L2 configuration fails closed", func(t *testing.T) {
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
		asset, _, _ := l.newAsset(t, a, 0)
		nilAnchor := l.app
		nilAnchor.DisableAnchor = false
		if ok, err := nilAnchor.AccessAllowed(ctx, a.id, asset, a.mem, "view"); ok || !errors.Is(err, ErrAuthzPending) || !errors.Is(err, ErrAnchor) {
			t.Fatalf("nil anchor: allowed=%v err=%v", ok, err)
		}
		nilRec := l.rec
		nilRec.DisableAnchor = false
		if _, err := nilRec.Run(ctx); !errors.Is(err, ErrAnchor) {
			t.Fatalf("nil anchor reconcile: %v", err)
		}
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
		w := mk("l1/", worm, dev.Public()).w
		w.Bootstrap = false
		if _, err := w.Write(ctx); !errors.Is(err, checkpoint.ErrNotFound) {
			t.Fatalf("empty prefix without Bootstrap: %v", err)
		}
		w = mk("l1b/", worm, dev.Public()).w
		w.Retain = w.ReaderMaxAge
		if _, err := w.Write(ctx); err == nil {
			t.Fatal("Retain <= ReaderMaxAge accepted")
		}
		w = mk("l1d/", worm, dev.Public()).w // Bootstrap set, head > 0, no approved head
		if _, err := w.Write(ctx); err == nil {
			t.Fatal("bootstrap on a non-empty ledger without BootstrapHead accepted")
		}
		w.BootstrapHead = bytes.Repeat([]byte{1}, 32)
		if _, err := w.Write(ctx); err == nil {
			t.Fatal("bootstrap with a BootstrapHead that is not the ledger head accepted")
		}
		w = boot(mk("l1c/", worm, dev.Public()).w)
		w.WORM = failPut{worm}
		if c, err := w.Write(ctx); err == nil || c.Counter != 0 || c.Sig != nil {
			t.Fatalf("failed put returned a checkpoint: %+v %v", c, err)
		}
	})

	// Review H1, the reviewer's exact exploit: a DB+backup operator copies the
	// checkpointed row from the live ledger, restores BOTH databases to before
	// revocation r, pastes the row verbatim (no MAC key needed) and points
	// bb.authz_state at the checkpoint. Head, row hash and MAC all match.
	t.Run("H1 row paste onto an old backup is DETECTED (decision, cold reader, reconcile, writer)", func(t *testing.T) {
		x := mk("h1/", worm, dev.Public())
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
		asset, _, _ := l.newAsset(t, a, 0)
		g := grantOf(asset)
		if _, err := boot(x.w).Write(ctx); err != nil {
			t.Fatal(err)
		}
		rollback := jointSnapshot("_h1") // the backup, taken BEFORE revocation r
		if _, err := x.app.RevokeGrant(ctx, a.id, g); err != nil {
			t.Fatal(err)
		}
		if _, err := x.app.SetLegalHold(ctx, a.id, asset, true); err != nil { // r+1: the row to paste
			t.Fatal(err)
		}
		c, err := x.w.Write(ctx)
		if err != nil || c.Seq != head() {
			t.Fatalf("checkpoint after r+1: %+v %v", c, err)
		}
		if ok, _ := x.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); ok {
			t.Fatal("revocation not effective")
		}
		if err := x.an.Sync(ctx); err != nil {
			t.Fatal(err)
		}
		if got, err := x.an.Latest(ctx); err != nil || got.Seq != c.Seq { // warm: memory holds r
			t.Fatalf("warm anchor: %+v %v", got, err)
		}
		var row []any
		{
			var tenant, kind, target, detail string
			var at time.Time
			var prev, hash, mac []byte
			if err := l.ledger.Pool.QueryRow(ctx, `SELECT tenant_id::text, kind, target_id::text, detail, at, prev_hash, hash, mac FROM entries WHERE seq = $1`, c.Seq).
				Scan(&tenant, &kind, &target, &detail, &at, &prev, &hash, &mac); err != nil {
				t.Fatal(err)
			}
			row = []any{c.Seq, tenant, kind, target, detail, at, prev, hash, mac}
		}
		rollback()

		lsu, err := pgx.Connect(ctx, onDB(t, l.dsn, l.ledgerDB)) // superuser on the ledger DB
		if err != nil {
			t.Fatal(err)
		}
		defer lsu.Close(ctx)
		ins := `INSERT INTO entries (seq, tenant_id, kind, target_id, detail, at, prev_hash, hash, mac) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)`
		if _, err := lsu.Exec(ctx, ins, row...); err == nil {
			t.Fatal("layer 2: the chain_insert trigger accepted a pasted row")
		} else {
			t.Logf("plain paste refused by the ledger trigger: %v", err)
		}
		for _, q := range []string{`ALTER TABLE entries DISABLE TRIGGER chain_insert`, ins, `ALTER TABLE entries ENABLE TRIGGER chain_insert`} {
			args := []any{}
			if q == ins {
				args = row
			}
			if _, err := lsu.Exec(ctx, q, args...); err != nil {
				t.Fatalf("%s: %v", q, err)
			}
		}
		msu, err := pgx.Connect(ctx, onDB(t, l.dsn, l.dbName)) // superuser on the main DB
		if err != nil {
			t.Fatal(err)
		}
		defer msu.Close(ctx)
		if _, err := msu.Exec(ctx, `UPDATE bb.authz_state SET reconciled_seq = $1, reconciled_hash = $2, reconciled_at = now(), fingerprint = bb.db_fingerprint() WHERE id = 1`,
			c.Seq, c.Hash); err != nil {
			t.Fatal(err)
		}
		if h := head(); h != c.Seq {
			t.Fatalf("setup: head %d, checkpoint %d", h, c.Seq)
		}
		if ok, err := l.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); !ok || err != nil {
			t.Fatalf("setup: without the anchor the pasted ledger must (wrongly) allow: %v %v", ok, err)
		}
		t.Log("without anchor: ALLOW (revocation r gone; head, row hash and MAC at the checkpoint all match)")
		ok, err := x.app.AccessAllowed(ctx, a.id, asset, a.mem, "view")
		if ok || !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("RESURRECTED by row paste (warm anchor): allowed=%v err=%v", ok, err)
		}
		t.Logf("warm anchor: DENY (%v)", err)
		cold := mk("h1/", worm, dev.Public())
		ok, err = cold.app.AccessAllowed(ctx, a.id, asset, a.mem, "view")
		if ok || !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("RESURRECTED by row paste (cold anchor): allowed=%v err=%v", ok, err)
		}
		t.Logf("cold anchor: DENY (%v)", err)
		if _, err := x.w.Write(ctx); !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("writer signed the pasted fork: %v", err)
		}
		if _, err := x.rec.Run(ctx); !errors.Is(err, ErrAnchor) || !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("anchored reconcile accepted the pasted ledger: %v", err)
		} else {
			t.Logf("reconcile: refused (%v)", err)
		}
	})
}

type failPut struct{ checkpoint.WORM }

func (failPut) PutOnce(context.Context, string, []byte, time.Time) error {
	return errors.New("worm write refused")
}
