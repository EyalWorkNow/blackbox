//go:build integration

package db

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/anchorwire"
	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jackc/pgx/v5"
)

// ROLLBACK-WIRING: the anchor exactly as the services build it from their
// environment (anchorwire.Load → Anchor / Writer / RunWriter), against REAL
// components: PostgreSQL (main DB + separate ledger DB), RustFS 1.0.6 Object
// Lock COMPLIANCE (WORM) and the DEV Ed25519 / OpenBao dev-mode transit signer.
// LOCAL VERIFICATION ONLY: no AWS/GCS/KMS was used.
func TestAnchorWiring(t *testing.T) {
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
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	pubDER, _ := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	bucket := "bb-wire-" + randHex(6)
	credPath := filepath.Join(t.TempDir(), "worm.cred")
	if err := os.WriteFile(credPath, []byte("access_key_id="+ak+"\nsecret_access_key="+sk+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	const maxAge = 6 * time.Second
	base := map[string]string{
		"BLACKBOX_ENV": "test", "BLACKBOX_ROLLBACK_ANCHOR": "worm", "BLACKBOX_LEDGER_ID": l.ledgerID,
		"BLACKBOX_ANCHOR_WORM_ENDPOINT": ep, "BLACKBOX_ANCHOR_WORM_BUCKET": bucket,
		"BLACKBOX_ANCHOR_WORM_CREDENTIALS_FILE": credPath,
		"BLACKBOX_ANCHOR_PUBLIC_KEY":            base64.StdEncoding.EncodeToString(pubDER),
		"BLACKBOX_ANCHOR_SIGNER":                "dev-ed25519", "BLACKBOX_ANCHOR_SIGNER_KEY_REF": hex.EncodeToString(seed),
		"BLACKBOX_ANCHOR_MAX_AGE": maxAge.String(), "BLACKBOX_ANCHOR_REFRESH": "100ms", "BLACKBOX_ANCHOR_TIMEOUT": "3s",
		"BLACKBOX_ANCHOR_COLD_START_TIMEOUT": "20s", "BLACKBOX_ANCHOR_INTERVAL": "1s", "BLACKBOX_ANCHOR_WATCH": "50ms",
		"BLACKBOX_ANCHOR_RETAIN": "1h", "BLACKBOX_ANCHOR_WRITE_TIMEOUT": "5s",
	}
	load := func(kv ...string) anchorwire.Config {
		t := t
		t.Helper()
		m := map[string]string{}
		for k, v := range base {
			m[k] = v
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		c, err := anchorwire.Load(func(k string) (string, bool) { v, ok := m[k]; return v, ok }, "BLACKBOX_", anchorwire.Writer)
		if err != nil {
			t.Fatal(err)
		}
		return c
	}
	if err := load("BLACKBOX_ANCHOR_WORM_PREFIX", "x/"+l.ledgerID+"/").CreateDevBucket(ctx); err != nil {
		t.Fatal(err)
	}
	headHex := func() string {
		var h []byte
		err := l.ledger.Pool.QueryRow(ctx, `SELECT hash FROM entries ORDER BY seq DESC LIMIT 1`).Scan(&h)
		if errors.Is(err, pgx.ErrNoRows) {
			return "empty"
		}
		if err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(h)
	}
	head := func() int64 {
		var h int64
		if err := l.ledger.Pool.QueryRow(ctx, `SELECT coalesce(max(seq), 0) FROM entries`).Scan(&h); err != nil {
			t.Fatal(err)
		}
		return h
	}
	type wired struct {
		c    anchorwire.Config
		w    *checkpoint.Writer
		an   *checkpoint.Anchor
		app  Lifecycle
		rec  Reconciler
		stop func()
	}
	// mk builds the process wiring for one WORM prefix. boot writes the first
	// checkpoint (the one-time bootstrap); run starts the writer loop.
	// The prefix must be <base>/<ledger id>/; a bare base gets the ledger id appended.
	// Many chains share this bucket, so mk bootstraps through the Writer directly;
	// the operator command (Config.Bootstrap) is tested on its own bucket below.
	mk := func(t *testing.T, prefix string, boot, run bool, kv ...string) *wired {
		t.Helper()
		if !strings.HasSuffix(prefix, l.ledgerID+"/") {
			prefix += l.ledgerID + "/"
		}
		x := &wired{c: load(append([]string{"BLACKBOX_ANCHOR_WORM_PREFIX", prefix}, kv...)...), stop: func() {}}
		var err error
		if x.w, err = x.c.Writer(l.ledger); err != nil {
			t.Fatal(err)
		}
		if boot {
			b, _ := x.c.Writer(l.ledger)
			b.Bootstrap, b.BootstrapHead = true, mustHex(t, headHex())
			if _, err := b.Write(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if run {
			rctx, cancel := context.WithCancel(ctx)
			done := make(chan struct{})
			go func() {
				defer close(done)
				x.c.RunWriter(rctx, x.w, l.ledger.Pool, func(err error) { t.Logf("writer %s: %v", prefix, err) })
			}()
			x.stop = func() { cancel(); <-done }
			t.Cleanup(x.stop)
		}
		x.an = x.c.Anchor(checkpoint.HashChain{Pool: l.ledger.Pool})
		x.app, x.rec = l.app, l.rec
		x.app.Anchor, x.rec.Anchor = x.an, x.c.Anchor(l.ledger)
		x.app.DisableAnchor, x.rec.DisableAnchor = false, false
		return x
	}
	// allowed first runs the anchor-LESS reconciler (DATA-04 max_staleness is 60 s and
	// this suite is slow under load); the anchor check is then the decision's own.
	allowed := func(x *wired, asset string) (bool, error) {
		_, _ = l.rec.Run(ctx)
		return x.app.AccessAllowed(ctx, a.id, asset, a.mem, "view")
	}
	waitAnchored := func(t *testing.T, an *checkpoint.Anchor, seq int64) checkpoint.Checkpoint {
		t.Helper()
		deadline := time.Now().Add(30 * time.Second)
		for {
			c, err := an.Latest(ctx)
			if err == nil && c.Seq >= seq {
				return c
			}
			if time.Now().After(deadline) {
				t.Logf("diagnostics: Sync=%v head=%d", an.Sync(ctx), head())
				t.Fatalf("seq %d not anchored within 30 s: counter %d seq %d %v", seq, c.Counter, c.Seq, err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	}
	waitAllowed := func(t *testing.T, x *wired, asset string, within time.Duration) {
		t.Helper()
		deadline := time.Now().Add(within)
		for {
			ok, err := allowed(x, asset)
			if ok {
				return
			}
			if time.Now().After(deadline) {
				t.Fatalf("not allowed again within %s: %v", within, err)
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	grantOf := func(asset string) (g string) {
		l.query(t, a.id, []any{&g}, `SELECT id::text FROM bb.grants WHERE asset_id=$1`, asset)
		return
	}
	cpName := func(prefix string, counter uint64) string {
		return fmt.Sprintf("%s%020d", prefix, math.MaxUint64-counter)
	}
	worm := load("BLACKBOX_ANCHOR_WORM_PREFIX", "x/"+l.ledgerID+"/").WORM()
	readCP := func(name string) checkpoint.Checkpoint {
		g, err := worm.Client.GetObject(ctx, &s3.GetObjectInput{Bucket: &bucket, Key: &name})
		if err != nil {
			t.Fatal(err)
		}
		defer g.Body.Close()
		var c checkpoint.Checkpoint
		if err := json.NewDecoder(g.Body).Decode(&c); err != nil {
			t.Fatal(err)
		}
		return c
	}

	// ---- database swaps (restore of a backup) ----
	copyDB := func(src, dst string) {
		mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s ALLOW_CONNECTIONS false`, src))
		mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='%s' AND pid<>pg_backend_pid()`, src))
		mustExec(t, l.super, fmt.Sprintf(`CREATE DATABASE %s TEMPLATE %s`, dst, src))
		mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s ALLOW_CONNECTIONS true`, src))
		mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s ALLOW_CONNECTIONS true`, dst))
		l.resetPools()
		t.Cleanup(func() { _, _ = l.super.Exec(ctx, "DROP DATABASE IF EXISTS "+dst+" WITH (FORCE)") })
	}
	// swap exchanges the contents of live and other (a restore; swapping again undoes it).
	swap := func(live, other string) {
		tmp := live + "_swap"
		for _, d := range []string{live, other} {
			mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s ALLOW_CONNECTIONS false`, d))
			mustExec(t, l.super, fmt.Sprintf(`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='%s' AND pid<>pg_backend_pid()`, d))
		}
		mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, live, tmp))
		mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, other, live))
		mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s RENAME TO %s`, tmp, other))
		for _, d := range []string{live, other} {
			mustExec(t, l.super, fmt.Sprintf(`ALTER DATABASE %s ALLOW_CONNECTIONS true`, d))
		}
		l.resetPools()
	}

	t.Run("head watch: an append by ANOTHER process is checkpointed without Notify", func(t *testing.T) {
		// Interval 1h: only the ledger-head watch can produce the second checkpoint.
		x := mk(t, "watch/", true, true, "BLACKBOX_ANCHOR_MAX_AGE", "3h", "BLACKBOX_ANCHOR_INTERVAL", "1h", "BLACKBOX_ANCHOR_RETAIN", "4h")
		asset, _, _ := l.newAsset(t, a, 0)
		before := head()
		if _, err := l.app.RevokeGrant(ctx, a.id, grantOf(asset)); err != nil { // l.app has no Notify: another process
			t.Fatal(err)
		}
		if head() <= before {
			t.Fatal("setup: no append")
		}
		start := time.Now()
		deadline := start.Add(10 * time.Second)
		for {
			c, err := x.an.Latest(ctx)
			if err == nil && c.Seq >= head() {
				t.Logf("append seq %d checkpointed (counter %d) after %s by the head watch", c.Seq, c.Counter, time.Since(start).Round(time.Millisecond))
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("append not checkpointed within 10 s (writer interval 1h): %+v %v", c, err)
			}
			time.Sleep(20 * time.Millisecond)
		}
	})

	t.Run("rollback of the DB, of the ledger, and of both is DENIED", func(t *testing.T) {
		x := mk(t, "rb/", true, true, "BLACKBOX_ANCHOR_MAX_AGE", "1h", "BLACKBOX_ANCHOR_RETAIN", "2h")
		asset, _, _ := l.newAsset(t, a, 0)
		g := grantOf(asset)
		waitAnchored(t, x.an, head())
		if ok, err := allowed(x, asset); !ok || err != nil {
			t.Fatalf("baseline: %v %v", ok, err)
		}
		mainBk, ledgerBk := l.dbName+"_rbk", l.ledgerDB+"_rbk"
		copyDB(l.dbName, mainBk)
		copyDB(l.ledgerDB, ledgerBk)
		if _, err := l.app.RevokeGrant(ctx, a.id, g); err != nil {
			t.Fatal(err)
		}
		revSeq := head()
		c := waitAnchored(t, x.an, revSeq)
		t.Logf("revocation seq %d anchored by counter %d", revSeq, c.Counter)
		if ok, _ := allowed(x, asset); ok {
			t.Fatal("revocation not effective")
		}

		swap(l.dbName, mainBk)
		// No reconcile here: the backup must stay untouched for the joint case below.
		ok, err := x.app.AccessAllowed(ctx, a.id, asset, a.mem, "view")
		t.Logf("main DB restored alone: allowed=%v err=%v", ok, err)
		if ok {
			t.Fatal("DB-only rollback resurrected the grant")
		}
		swap(l.dbName, mainBk)

		swap(l.ledgerDB, ledgerBk)
		ok, err = allowed(x, asset)
		t.Logf("ledger restored alone: allowed=%v err=%v (DATA-04 already refuses a ledger older than the DB)", ok, err)
		if ok {
			t.Fatalf("ledger-only rollback allowed: %v", err)
		}
		if _, err := x.rec.Run(ctx); err == nil {
			t.Fatal("anchored reconcile accepted a rolled-back ledger")
		} else {
			t.Logf("anchored reconcile: refused (%v)", err)
		}
		if _, err := x.w.Write(ctx); !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("writer signed a rolled-back ledger: %v", err)
		}
		swap(l.ledgerDB, ledgerBk)

		swap(l.dbName, mainBk)
		swap(l.ledgerDB, ledgerBk)
		if _, err := l.rec.Run(ctx); err != nil { // control: the restore is internally consistent
			t.Fatalf("anchor-less reconcile of the joint restore: %v", err)
		}
		if ok, err := l.app.AccessAllowed(ctx, a.id, asset, a.mem, "view"); !ok || err != nil {
			t.Fatalf("control: without the anchor the joint rollback must (wrongly) allow: %v %v", ok, err)
		}
		ok, err = allowed(x, asset)
		t.Logf("DB+ledger restored together: without anchor ALLOW; with env-wired anchor allowed=%v err=%v", ok, err)
		if ok || !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("joint rollback: allowed=%v err=%v", ok, err)
		}
		if _, err := x.rec.Run(ctx); !errors.Is(err, ErrAnchor) || !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("anchored reconcile accepted the joint rollback: %v", err)
		}
		cold := mk(t, "rb/", false, false, "BLACKBOX_ANCHOR_MAX_AGE", "1h", "BLACKBOX_ANCHOR_RETAIN", "2h")
		if ok, err := allowed(cold, asset); ok || !errors.Is(err, checkpoint.ErrRolledBack) {
			t.Fatalf("fresh process after restore: %v %v", ok, err)
		}
		swap(l.ledgerDB, ledgerBk)
		swap(l.dbName, mainBk)
		if _, err := l.rec.Run(ctx); err != nil {
			t.Fatal(err)
		}
	})

	t.Run("missing checkpoints: empty prefix denies; writer refuses to start a chain", func(t *testing.T) {
		x := mk(t, "none-"+randHex(3)+"/", false, false)
		if ok, err := allowed(x, a.asset); ok || !errors.Is(err, checkpoint.ErrNotFound) {
			t.Fatalf("empty prefix: %v %v", ok, err)
		}
		if _, err := x.w.Write(ctx); !errors.Is(err, checkpoint.ErrNotFound) {
			t.Fatalf("writer without bootstrap: %v", err)
		}
		t.Log("empty prefix: DENY; writer without bootstrap: refuses")
	})

	t.Run("operator bootstrap (TOFU) refuses wrong heads, re-bootstrap and a moved chain", func(t *testing.T) {
		b2 := "bb-boot-" + randHex(5)
		cfg := func(base string) anchorwire.Config {
			return load("BLACKBOX_ANCHOR_WORM_BUCKET", b2, "BLACKBOX_ANCHOR_WORM_PREFIX", base+l.ledgerID+"/")
		}
		if err := cfg("ok/").CreateDevBucket(ctx); err != nil {
			t.Fatal(err)
		}
		expect := func(name string, err error, want string) {
			t.Helper()
			if err == nil || !strings.Contains(err.Error(), want) {
				t.Fatalf("%s: want %q, got %v", name, want, err)
			}
			t.Logf("%s: refused (%v)", name, err)
		}
		put := func(key string) {
			t.Helper()
			if err := cfg("x/").WORM().PutOnce(ctx, key, []byte("{}"), time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
		}
		// Other ledgers' chains and unrelated objects may share the bucket and the base.
		put("ok/" + "0b5f4c8e-0000-4000-8000-0000000000aa/" + strings.Repeat("1", 20))
		put("ok/unrelated")
		_, err := cfg("ok/").Bootstrap(ctx, l.ledger, strings.Repeat("00", 32))
		expect("head that is not the ledger head", err, "bootstrap refused: ledger head")
		_, err = cfg("ok/").Bootstrap(ctx, l.ledger, "empty")
		expect("'empty' on a ledger with entries", err, "bootstrap refused: ledger head")
		if _, err := cfg("ok/").Bootstrap(ctx, l.ledger, headHex()); err != nil {
			t.Fatalf("first bootstrap next to another ledger's chain: %v", err)
		}
		t.Log("first bootstrap accepted next to another ledger's chain and unrelated objects")
		_, err = cfg("ok/").Bootstrap(ctx, l.ledger, headHex())
		expect("second bootstrap of the same chain", err, "is not empty")
		_, err = cfg("moved/").Bootstrap(ctx, l.ledger, headHex())
		expect("new chain for the same ledger under another base", err, "exist under another prefix")
		put("busy/" + l.ledgerID + "/leftover.json") // not checkpoint-named, but inside the target prefix
		_, err = cfg("busy/").Bootstrap(ctx, l.ledger, headHex())
		expect("target prefix not empty", err, "is not empty")
	})

	t.Run("invalid or forged checkpoint injected into WORM denies (sticky)", func(t *testing.T) {
		for _, kind := range []string{"forged", "malformed", "wrong-ledger", "renamed"} {
			prefix := "inj-" + kind + "/" + l.ledgerID + "/"
			x := mk(t, prefix, true, false, "BLACKBOX_ANCHOR_MAX_AGE", "1h", "BLACKBOX_ANCHOR_RETAIN", "2h")
			if ok, err := allowed(x, a.asset); !ok {
				t.Fatalf("%s baseline: %v", kind, err)
			}
			cur, _ := x.an.Latest(ctx)
			other := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{7}, 32))
			next := checkpoint.Checkpoint{LedgerID: l.ledgerID, Counter: cur.Counter + 1, Seq: cur.Seq, Hash: cur.Hash, At: time.Now().UnixMicro()}
			signed := fmt.Appendf(nil, "blackbox.ledger.checkpoint.v1|%s|%d|%d|%x|%d", next.LedgerID, next.Counter, next.Seq, next.Hash, next.At)
			name := cpName(prefix, next.Counter)
			var body []byte
			switch kind {
			case "forged":
				next.Sig = ed25519.Sign(other, signed)
				body, _ = json.Marshal(next)
			case "malformed":
				body = []byte(`{"ledger_id":`)
			case "wrong-ledger": // validly signed, other ledger
				next.LedgerID = "00000000-0000-4000-8000-000000000000"
				next.Sig = ed25519.Sign(ed25519.NewKeyFromSeed(seed), fmt.Appendf(nil, "blackbox.ledger.checkpoint.v1|%s|%d|%d|%x|%d", next.LedgerID, next.Counter, next.Seq, next.Hash, next.At))
				body, _ = json.Marshal(next)
			case "renamed": // a valid body stored under a newer name
				body, _ = json.Marshal(cur)
				name = cpName(prefix, cur.Counter+5)
			}
			if err := worm.PutOnce(ctx, name, body, time.Now().Add(time.Hour)); err != nil {
				t.Fatal(err)
			}
			if n, _, err := worm.First(ctx, prefix); n != name {
				t.Fatalf("%s: WORM newest is %s (%v), injected %s", kind, n, err, name)
			}
			time.Sleep(150 * time.Millisecond) // > Refresh
			deadline := time.Now().Add(3 * time.Second)
			for {
				ok, err := allowed(x, a.asset)
				if !ok && errors.Is(err, checkpoint.ErrInvalid) {
					t.Logf("%s: DENY (%v)", kind, err)
					break
				}
				if time.Now().After(deadline) {
					t.Fatalf("%s: allowed=%v err=%v", kind, ok, err)
				}
				time.Sleep(50 * time.Millisecond)
			}
			if ok, _ := allowed(x, a.asset); ok {
				t.Fatalf("%s: integrity failure not sticky", kind)
			}
			if _, err := x.w.Write(ctx); !errors.Is(err, checkpoint.ErrInvalid) {
				t.Fatalf("%s: writer extended past an invalid newest object: %v", kind, err)
			}
		}
	})

	t.Run("stale: writer stopped → deny at MaxAge; writer back → allow", func(t *testing.T) {
		x := mk(t, "stale/", true, true)
		waitAllowed(t, x, a.asset, 15*time.Second)
		x.stop()
		stopped := time.Now()
		sawAllow := false
		for {
			ok, err := allowed(x, a.asset)
			if ok {
				sawAllow = true
			} else {
				if !errors.Is(err, checkpoint.ErrStale) {
					t.Fatalf("denied for the wrong reason: %v", err)
				}
				t.Logf("writer stopped: DENY after %s (%v)", time.Since(stopped).Round(100*time.Millisecond), err)
				break
			}
			if time.Since(stopped) > maxAge+3*time.Second {
				t.Fatal("still allowed well after MaxAge without new checkpoints")
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !sawAllow {
			t.Fatal("no cached decision after the writer stopped (expected cache until MaxAge)")
		}
		mk(t, "stale/", false, true) // the writer restarts
		waitAllowed(t, x, a.asset, 15*time.Second)
	})

	t.Run("substitution of an older valid checkpoint", func(t *testing.T) {
		prefix := "sub/" + l.ledgerID + "/"
		const subAge = 25 * time.Second // ANCHOR_INTERVAL (10 s default) must stay below MaxAge/2
		x := mk(t, prefix, true, false, "BLACKBOX_ANCHOR_MAX_AGE", subAge.String())
		sw := &swWORM{}
		sw.set(worm)
		x.an.WORM = sw // before the first refresh
		for range 3 {
			if _, err := x.w.Write(ctx); err != nil {
				t.Fatal(err)
			}
		}
		if ok, err := allowed(x, a.asset); !ok {
			t.Fatal(err)
		}
		cur, _ := x.an.Latest(ctx)
		old := cpName(prefix, cur.Counter-2)
		replay := oldWORM{S3: worm, name: old}
		// A warm reader never goes backwards.
		sw.set(replay)
		var ok bool
		var err error
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if ok, err = allowed(x, a.asset); !ok || time.Now().After(deadline) {
				break // a warm caller uses the cache while the refresh it started runs
			}
		}
		if ok || !errors.Is(err, checkpoint.ErrInvalid) {
			t.Fatalf("warm reader accepted an older checkpoint: %v %v", ok, err)
		}
		t.Logf("warm reader shown counter %d after %d: DENY (%v)", cur.Counter-2, cur.Counter, err)
		// RESIDUAL (rollback-resistance.md §3.2): a COLD reader shown an older
		// checkpoint that is still younger than MaxAge accepts it.
		cold := mk(t, prefix, false, false, "BLACKBOX_ANCHOR_MAX_AGE", subAge.String())
		cold.an.WORM = replay // before its first refresh
		if ok, err := allowed(cold, a.asset); !ok {
			t.Fatalf("residual no longer reproduces — update rollback-resistance.md: %v", err)
		}
		t.Log("RESIDUAL reproduced: cold reader accepts an older checkpoint younger than MaxAge")
		at := readCP(old).At
		time.Sleep(time.Until(time.UnixMicro(at).Add(subAge + 100*time.Millisecond)))
		cold2 := mk(t, prefix, false, false, "BLACKBOX_ANCHOR_MAX_AGE", subAge.String())
		cold2.an.WORM = replay
		if ok, err := allowed(cold2, a.asset); ok || !errors.Is(err, checkpoint.ErrStale) {
			t.Fatalf("older checkpoint beyond MaxAge: %v %v", ok, err)
		}
		t.Log("cold reader shown an older checkpoint beyond MaxAge: DENY (stale)")
	})

	t.Run("network partition to WORM: cache until MaxAge, then deny; heal → allow", func(t *testing.T) {
		px := newProxy(t, strings.TrimPrefix(ep, "http://"))
		x := mk(t, "part/", true, true, "BLACKBOX_ANCHOR_WORM_ENDPOINT", "http://"+px.addr)
		// The writer keeps writing directly; only this reader is partitioned.
		mk(t, "part/", false, true)
		waitAllowed(t, x, a.asset, 15*time.Second)
		px.cut(true)
		cut := time.Now()
		sawAllow := false
		for {
			ok, err := allowed(x, a.asset)
			if ok {
				sawAllow = true
			} else {
				if !errors.Is(err, checkpoint.ErrStale) {
					t.Fatalf("partitioned: denied for the wrong reason: %v", err)
				}
				t.Logf("partition: served from cache, DENY after %s (%v)", time.Since(cut).Round(100*time.Millisecond), err)
				break
			}
			if time.Since(cut) > maxAge+4*time.Second {
				t.Fatal("still allowed well past MaxAge while WORM is unreachable")
			}
			time.Sleep(50 * time.Millisecond)
		}
		if !sawAllow {
			t.Fatal("no cached decision during the partition (expected cache until MaxAge)")
		}
		coldx := mk(t, "part/", false, false, "BLACKBOX_ANCHOR_WORM_ENDPOINT", "http://"+px.addr)
		if ok, err := allowed(coldx, a.asset); ok {
			t.Fatal("cold reader allowed while WORM is unreachable")
		} else {
			t.Logf("cold reader during partition: DENY (%v)", err)
		}
		px.cut(false)
		waitAllowed(t, x, a.asset, 15*time.Second)
		t.Log("partition healed: ALLOW again")
	})

	t.Run("clock discrepancies between writer and reader", func(t *testing.T) {
		// Writer ahead beyond MaxSkew (5 s). MaxAge 1h where staleness is not the subject (host load).
		x := mk(t, "clk-ahead/", true, false, "BLACKBOX_ANCHOR_MAX_AGE", "1h", "BLACKBOX_ANCHOR_RETAIN", "2h")
		if ok, err := allowed(x, a.asset); !ok {
			t.Fatal(err)
		}
		lead := 30 * time.Second // well beyond MaxSkew even when the refresh runs seconds later (host load)
		x.w.Now = func() time.Time { return time.Now().Add(lead) }
		if _, err := x.w.Write(ctx); err != nil {
			t.Fatal(err)
		}
		var ok bool
		var err error
		for deadline := time.Now().Add(5 * time.Second); ; time.Sleep(50 * time.Millisecond) {
			if ok, err = allowed(x, a.asset); !ok || time.Now().After(deadline) {
				break
			}
		}
		if ok || !errors.Is(err, checkpoint.ErrInvalid) {
			t.Fatalf("future-dated checkpoint: %v %v", ok, err)
		}
		t.Logf("writer %s ahead: DENY (%v)", lead, err)
		// Corrected writer clock: it refuses to extend a future-dated newest
		// checkpoint until real time catches up within its 5 s skew.
		x.w.Now = nil
		_, err = x.w.Write(ctx)
		if !errors.Is(err, checkpoint.ErrInvalid) {
			t.Fatalf("corrected writer immediately: %v", err)
		}
		t.Logf("writer clock corrected: refuses until the lead drops under 5 s (%v)", err)
		deadline := time.Now().Add(lead)
		for {
			if _, err = x.w.Write(ctx); err == nil {
				break
			}
			if time.Now().After(deadline) {
				t.Fatalf("writer never recovered: %v", err)
			}
			time.Sleep(200 * time.Millisecond)
		}
		waitAllowed(t, x, a.asset, 15*time.Second)
		t.Log("after the lead passed: writer resumes, reader recovers (sticky cleared by a newer verified checkpoint)")

		// Writer behind by more than MaxAge: its checkpoints look stale.
		y := mk(t, "clk-behind/", false, false, "BLACKBOX_ANCHOR_MAX_AGE", "25s")
		y.w.Now = func() time.Time { return time.Now().Add(-30 * time.Second) }
		y.w.Bootstrap, y.w.BootstrapHead = true, mustHex(t, headHex())
		if _, err := y.w.Write(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, err := allowed(y, a.asset); ok || !errors.Is(err, checkpoint.ErrStale) {
			t.Fatalf("writer 30 s behind (MaxAge 25 s): %v %v", ok, err)
		} else {
			t.Logf("writer 30 s behind (MaxAge 25 s): DENY (%v)", err)
		}
		// Within tolerance both ways: allowed.
		z := mk(t, "clk-ok/", false, false, "BLACKBOX_ANCHOR_MAX_AGE", "1h", "BLACKBOX_ANCHOR_RETAIN", "2h")
		z.w.Now = func() time.Time { return time.Now().Add(2 * time.Second) }
		z.w.Bootstrap, z.w.BootstrapHead = true, mustHex(t, headHex())
		if _, err := z.w.Write(ctx); err != nil {
			t.Fatal(err)
		}
		if ok, err := allowed(z, a.asset); !ok {
			t.Fatalf("writer 2 s ahead (within MaxSkew): %v", err)
		}
	})

	t.Run("two writers race on the same prefix", func(t *testing.T) {
		prefix := "race/" + l.ledgerID + "/"
		x := mk(t, prefix, true, false)
		w2, _ := x.c.Writer(l.ledger)
		var ok, exists, other atomic.Int64
		var wg sync.WaitGroup
		var grants []string
		for range 10 {
			asset, _, _ := l.newAsset(t, a, 0)
			grants = append(grants, grantOf(asset))
		}
		stopApp := make(chan struct{})
		go func() { // appends while the writers race
			for _, g := range grants {
				select {
				case <-stopApp:
					return
				default:
				}
				_, _ = l.app.RevokeGrant(ctx, a.id, g)
				time.Sleep(20 * time.Millisecond)
			}
		}()
		for _, w := range []*checkpoint.Writer{x.w, w2} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for range 15 {
					_, err := w.Write(ctx)
					switch {
					case err == nil:
						ok.Add(1)
					case errors.Is(err, checkpoint.ErrExists):
						exists.Add(1)
					default:
						other.Add(1)
						t.Errorf("writer: %v", err)
					}
				}
			}()
		}
		wg.Wait()
		close(stopApp)
		t.Logf("30 writes: %d stored, %d lost the put-once race (ErrExists), %d other errors", ok.Load(), exists.Load(), other.Load())
		if other.Load() != 0 || ok.Load() == 0 {
			t.Fatal("unexpected outcome")
		}
		// Every counter 1..N exists exactly once (First refuses several versions).
		out, err := worm.Client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &bucket, Prefix: aws.String(prefix)})
		if err != nil {
			t.Fatal(err)
		}
		seen := map[string]int{}
		for _, v := range out.Versions {
			seen[aws.ToString(v.Key)]++
		}
		n := uint64(ok.Load()) + 1 // + bootstrap
		for c := uint64(1); c <= n; c++ {
			if seen[cpName(prefix, c)] != 1 {
				t.Fatalf("counter %d stored %d times (objects %d)", c, seen[cpName(prefix, c)], len(seen))
			}
		}
		if len(seen) != int(n) {
			t.Fatalf("%d objects for %d checkpoints", len(seen), n)
		}
		if _, err := x.w.Write(ctx); err != nil {
			t.Fatal(err)
		}
		waitAllowed(t, x, a.asset, 15*time.Second)
	})

	t.Run("interrupted checkpoint write, then writer restart", func(t *testing.T) {
		prefix := "intr/" + l.ledgerID + "/"
		x := mk(t, prefix, true, false, "BLACKBOX_ANCHOR_MAX_AGE", "1h", "BLACKBOX_ANCHOR_RETAIN", "2h")
		cur, _ := x.an.Latest(ctx)
		// (a) the put never reaches WORM.
		x.w.WORM = failPut{worm}
		if _, err := x.w.Write(ctx); err == nil {
			t.Fatal("failed put reported success")
		}
		// (b) the put lands but the response is lost.
		x.w.WORM = lostReply{worm}
		if _, err := x.w.Write(ctx); err == nil {
			t.Fatal("setup: lost reply should surface as an error")
		}
		// (b2) a WORM that hangs: each Write in Run is bounded by WriteTimeout (L4).
		hw := &checkpoint.Writer{WORM: hangWORM{worm}, Signer: x.w.Signer, Pub: x.w.Pub, Ledger: l.ledger, LedgerID: l.ledgerID, Prefix: x.w.Prefix,
			Retain: x.w.Retain, ReaderMaxAge: x.w.ReaderMaxAge, WriteTimeout: 200 * time.Millisecond}
		hctx, hcancel := context.WithCancel(ctx)
		herr := make(chan error, 1)
		go hw.Run(hctx, time.Hour, func(err error) {
			select {
			case herr <- err:
			default:
			}
		})
		select {
		case err := <-herr:
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("hung WORM: %v", err)
			}
			t.Logf("hung WORM: write bounded (%v)", err)
		case <-time.After(10 * time.Second):
			t.Fatal("writer stalled on a hung WORM")
		}
		hcancel()
		// (c) the connection is cut in the middle of the request body (no SDK retry).
		px := newProxy(t, strings.TrimPrefix(ep, "http://"))
		px.cutMidPut.Store(true)
		x.w.WORM = putVia{WORM: worm, put: checkpoint.S3{Client: s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String("http://" + px.addr), UsePathStyle: true,
			Credentials: credentials.NewStaticCredentialsProvider(ak, sk, ""), RetryMaxAttempts: 1}), Bucket: bucket}}
		_, err := x.w.Write(ctx)
		t.Logf("PUT cut mid-body: %v", err)
		if err == nil {
			t.Fatal("cut PUT reported success")
		}
		out, err := worm.Client.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &bucket, Prefix: aws.String(prefix)})
		if err != nil {
			t.Fatal(err)
		}
		t.Logf("objects after the three interrupted writes: %d (bootstrap + the landed one)", len(out.Versions))
		if len(out.Versions) != 2 {
			t.Fatalf("a failed or cut put left an object (or the landed one is missing): %d", len(out.Versions))
		}
		// Restart: a new writer continues the chain after the landed checkpoint.
		y := mk(t, prefix, false, false, "BLACKBOX_ANCHOR_MAX_AGE", "1h", "BLACKBOX_ANCHOR_RETAIN", "2h")
		c, err := y.w.Write(ctx)
		if err != nil || c.Counter != cur.Counter+2 {
			t.Fatalf("restarted writer: %+v %v (want counter %d)", c, err, cur.Counter+2)
		}
		waitAllowed(t, y, a.asset, 15*time.Second)
		if ok, err := allowed(x, a.asset); !ok {
			t.Fatalf("warm reader after recovery: %v", err)
		}
		t.Logf("restarted writer stored counter %d; readers allow", c.Counter)
	})

	t.Run("OpenBao transit signer wired from env (dev-mode server)", func(t *testing.T) {
		addr, root := os.Getenv("BLACKBOX_TEST_BAO_ADDR"), os.Getenv("BLACKBOX_TEST_BAO_TOKEN")
		if addr == "" || root == "" {
			t.Fatal("BLACKBOX_TEST_BAO_* not set (real OpenBao required; never skipped silently)")
		}
		call := func(tok, method, path, body string) map[string]any {
			req, _ := http.NewRequestWithContext(ctx, method, addr+"/v1/"+path, strings.NewReader(body))
			req.Header.Set("X-Vault-Token", tok)
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			var out map[string]any
			_ = json.NewDecoder(resp.Body).Decode(&out)
			if resp.StatusCode/100 != 2 {
				t.Fatalf("%s %s: %d %v", method, path, resp.StatusCode, out)
			}
			return out
		}
		mount := "transit-" + randHex(4)
		call(root, "POST", "sys/mounts/"+mount, `{"type":"transit"}`)
		call(root, "POST", mount+"/keys/checkpoint", `{"type":"ecdsa-p256","exportable":false}`)
		k := call(root, "GET", mount+"/keys/checkpoint", "")
		pemKey := k["data"].(map[string]any)["keys"].(map[string]any)["1"].(map[string]any)["public_key"].(string)
		pj, _ := json.Marshal(map[string]string{"policy": `path "` + mount + `/sign/checkpoint" { capabilities = ["update"] }`})
		call(root, "PUT", "sys/policies/acl/cp-"+mount, string(pj))
		tok := call(root, "POST", "auth/token/create", `{"policies":["cp-`+mount+`"],"no_default_policy":true,"ttl":"10m"}`)["auth"].(map[string]any)["client_token"].(string)
		tokFile := filepath.Join(t.TempDir(), "bao.token")
		if err := os.WriteFile(tokFile, []byte(tok+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		x := mk(t, "bao/", true, false, "BLACKBOX_ANCHOR_SIGNER", "openbao-transit", "BLACKBOX_ANCHOR_SIGNER_KEY_REF", "checkpoint",
			"BLACKBOX_ANCHOR_BAO_ADDR", addr, "BLACKBOX_ANCHOR_BAO_TOKEN_FILE", tokFile, "BLACKBOX_ANCHOR_BAO_MOUNT", mount, "BLACKBOX_ANCHOR_PUBLIC_KEY", pemKey)
		if ok, err := allowed(x, a.asset); !ok {
			t.Fatalf("transit-signed chain: %v", err)
		}
		c, _ := x.an.Latest(ctx)
		t.Logf("checkpoint counter %d signed by OpenBao transit ecdsa-p256 (least-privilege token), verified with the pinned key", c.Counter)
	})

	t.Run("start-up refuses a bucket without Object Lock and an unreachable WORM", func(t *testing.T) {
		plain := "bb-plain-" + randHex(4)
		if _, err := worm.Client.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &plain}); err != nil {
			t.Fatal(err)
		}
		if err := load("BLACKBOX_ANCHOR_WORM_PREFIX", "x/"+l.ledgerID+"/", "BLACKBOX_ANCHOR_WORM_BUCKET", plain).CheckWORM(ctx); err == nil {
			t.Fatal("bucket without Object Lock accepted")
		} else {
			t.Logf("no Object Lock: %v", err)
		}
		if err := load("BLACKBOX_ANCHOR_WORM_PREFIX", "x/"+l.ledgerID+"/").CheckWORM(ctx); err != nil {
			t.Fatalf("locked bucket refused: %v", err)
		}
		wctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		if err := load("BLACKBOX_ANCHOR_WORM_PREFIX", "x/"+l.ledgerID+"/", "BLACKBOX_ANCHOR_WORM_ENDPOINT", "http://127.0.0.1:1").WaitWORM(wctx); err == nil {
			t.Fatal("unreachable WORM accepted at start-up")
		}
	})
}

func mustHex(t *testing.T, s string) []byte {
	t.Helper()
	if s == "empty" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// oldWORM serves one fixed (older) object as the newest: a listing rewritten
// on the network path.
type oldWORM struct {
	checkpoint.S3
	name string
}

func (o oldWORM) First(ctx context.Context, _ string) (string, []byte, error) {
	g, err := o.Client.GetObject(ctx, &s3.GetObjectInput{Bucket: &o.Bucket, Key: &o.name})
	if err != nil {
		return "", nil, err
	}
	defer g.Body.Close()
	b, err := io.ReadAll(g.Body)
	return o.name, b, err
}

// hangWORM never answers First until the caller's ctx ends.
type hangWORM struct{ checkpoint.S3 }

func (hangWORM) First(ctx context.Context, _ string) (string, []byte, error) {
	<-ctx.Done()
	return "", nil, ctx.Err()
}

// lostReply stores the object, then reports a failure (the response was lost).
type lostReply struct{ checkpoint.S3 }

func (l lostReply) PutOnce(ctx context.Context, name string, body []byte, until time.Time) error {
	if err := l.S3.PutOnce(ctx, name, body, until); err != nil {
		return err
	}
	return errors.New("connection reset (response lost after the put landed)")
}

// proxy is a TCP proxy in front of RustFS: cut(true) is a network partition;
// cutMidPut closes the next PUT after its headers and 10 body bytes.
type proxy struct {
	addr      string
	down      atomic.Bool
	cutMidPut atomic.Bool
	mu        sync.Mutex
	conns     map[net.Conn]bool
}

func newProxy(t *testing.T, upstream string) *proxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &proxy{addr: ln.Addr().String(), conns: map[net.Conn]bool{}}
	t.Cleanup(func() { ln.Close(); p.cut(true) })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			if p.down.Load() {
				c.Close()
				continue
			}
			go p.serve(c, upstream)
		}
	}()
	return p
}

func (p *proxy) track(cs ...net.Conn) {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, c := range cs {
		p.conns[c] = true
	}
}

func (p *proxy) cut(down bool) {
	p.down.Store(down)
	if !down {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	for c := range p.conns {
		c.Close()
	}
	p.conns = map[net.Conn]bool{}
}

func (p *proxy) serve(c net.Conn, upstream string) {
	u, err := net.Dial("tcp", upstream)
	if err != nil {
		c.Close()
		return
	}
	p.track(c, u)
	go func() { _, _ = io.Copy(c, u); c.Close() }()
	if !p.cutMidPut.Load() {
		_, _ = io.Copy(u, c)
		u.Close()
		return
	}
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := c.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if i := bytes.Index(buf, []byte("\r\n\r\n")); i >= 0 && bytes.HasPrefix(buf, []byte("PUT ")) && len(buf) >= i+4+10 {
			_, _ = u.Write(buf[:i+4+10])
			p.cutMidPut.Store(false)
			u.Close()
			c.Close()
			return
		} else if i >= 0 && !bytes.HasPrefix(buf, []byte("PUT ")) {
			_, _ = u.Write(buf)
			_, _ = io.Copy(u, c)
			u.Close()
			return
		}
		if err != nil {
			u.Close()
			return
		}
	}
}

// swWORM switches the store a reader sees (no data race with refreshes).
type swWORM struct{ v atomic.Value }

type wormBox struct{ checkpoint.WORM }

func (s *swWORM) set(w checkpoint.WORM) { s.v.Store(wormBox{w}) }
func (s *swWORM) PutOnce(ctx context.Context, n string, b []byte, u time.Time) error {
	return s.v.Load().(wormBox).PutOnce(ctx, n, b, u)
}
func (s *swWORM) First(ctx context.Context, p string) (string, []byte, error) {
	return s.v.Load().(wormBox).First(ctx, p)
}

// putVia sends PutOnce through one store and reads through another.
type putVia struct {
	checkpoint.WORM
	put checkpoint.WORM
}

func (p putVia) PutOnce(ctx context.Context, n string, b []byte, u time.Time) error {
	return p.put.PutOnce(ctx, n, b, u)
}
