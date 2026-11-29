//go:build integration

package db

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"os"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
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
		w := &checkpoint.Writer{WORM: store, Signer: dev, Pub: dev.Public(), Ledger: l.ledger, LedgerID: l.ledgerID, Prefix: prefix, Retain: time.Hour}
		an := &checkpoint.Anchor{WORM: store, Pub: pub, LedgerID: l.ledgerID, Prefix: prefix, MaxAge: time.Minute, MaxSkew: 5 * time.Second}
		app, rec := l.app, l.rec
		app.Anchor, rec.Anchor = an, an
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
		if _, err := x.w.Write(ctx); err != nil {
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
		if _, err := forged.w.Write(ctx); err != nil {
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
		if _, err := x.w.Write(ctx); err != nil {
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
}
