//go:build integration

package main

import (
	"context"
	"crypto/rand"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/config"
)

// breakableWORM fails every read while broken (stands in for a WORM outage or
// a bucket the reader can no longer verify).
type breakableWORM struct {
	checkpoint.WORM
	broken atomic.Bool
}

func (b *breakableWORM) First(ctx context.Context, prefix string) (string, []byte, error) {
	if b.broken.Load() {
		return "", nil, errors.New("worm unavailable (test)")
	}
	return b.WORM.First(ctx, prefix)
}

// OPS NEW-1: an IDLE Data Pool server (no decisions, only readiness probes)
// stays ready past the anchor's MaxAge while the WORM and writer are healthy,
// and goes not-ready once the WORM stops verifying — real RustFS Object Lock
// bucket, real ledger, real checkpoint writer.
func TestReadyzAnchorIdleServer(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	ep, ak, sk := os.Getenv("BLACKBOX_TEST_S3_ENDPOINT"), os.Getenv("BLACKBOX_TEST_S3_ACCESS_KEY"), os.Getenv("BLACKBOX_TEST_S3_SECRET_KEY")
	if ep == "" || ak == "" || sk == "" {
		t.Fatal("BLACKBOX_TEST_S3_* not set (real object storage required; never skipped silently)")
	}
	s3c := s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(ep), UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(ak, sk, "")})
	bucket := "bb-ops-anchor-" + mustRand(5)
	if _, err := s3c.CreateBucket(ctx, &s3.CreateBucketInput{Bucket: &bucket, ObjectLockEnabledForBucket: aws.Bool(true)}); err != nil {
		t.Fatal(err)
	}
	worm := checkpoint.S3{Client: s3c, Bucket: bucket}
	seed := make([]byte, 32)
	_, _ = rand.Read(seed)
	dev, err := checkpoint.NewDevEd25519(seed)
	if err != nil {
		t.Fatal(err)
	}
	lid, err := e.ledger.ID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var head []byte
	if err := e.ledger.Pool.QueryRow(ctx, `SELECT hash FROM entries ORDER BY seq DESC LIMIT 1`).Scan(&head); err != nil && !errors.Is(err, pgx.ErrNoRows) {
		t.Fatal(err)
	}
	const maxAge = 3 * time.Second
	prefix := "ledger/" + lid + "/"
	w := &checkpoint.Writer{WORM: worm, Signer: dev, Pub: dev.Public(), Ledger: e.ledger, LedgerID: lid, Prefix: prefix,
		Retain: time.Hour, ReaderMaxAge: maxAge, Bootstrap: true, BootstrapHead: head}
	if _, err := w.Write(ctx); err != nil {
		t.Fatal(err)
	}
	wctx, stopWriter := context.WithCancel(ctx)
	defer stopWriter()
	go w.Run(wctx, 500*time.Millisecond, func(err error) { t.Log("writer:", err) })

	bw := &breakableWORM{WORM: worm}
	an := &checkpoint.Anchor{WORM: bw, Pub: dev.Public(), LedgerID: lid, Prefix: prefix, Ledger: checkpoint.HashChain{Pool: e.ledger.Pool},
		MaxAge: maxAge, MaxSkew: time.Second, Refresh: 500 * time.Millisecond, Timeout: 2 * time.Second}
	if err := an.Sync(ctx); err != nil {
		t.Fatalf("anchor sync: %v", err)
	}
	o := &Ops{Log: quiet, CacheTTL: time.Nanosecond, Timeout: time.Minute,
		Checks: poolChecks(e.svc, config.EnvProd, anchorProbe{an})}
	srv := httptest.NewServer(o.OpsHandler())
	defer srv.Close()
	probe := func() (int, string) {
		t.Helper()
		resp, err := http.Get(srv.URL + "/readyz")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		t.Logf("readyz %d %s (anchor passive status: ready=%v %s)", resp.StatusCode, b, an.Status().Ready, an.Status().Error)
		return resp.StatusCode, string(b)
	}
	if code, b := probe(); code != 200 || !strings.Contains(b, `"rollback_anchor":"ok"`) {
		t.Fatalf("fresh anchor must be ready: %d %s", code, b)
	}
	// Idle: no decisions for longer than MaxAge; only the probe touches the anchor.
	time.Sleep(maxAge + time.Second)
	if code, b := probe(); code != 200 || !strings.Contains(b, `"rollback_anchor":"ok"`) {
		t.Fatalf("idle server with a healthy WORM went not-ready after MaxAge: %d %s", code, b)
	}
	// WORM broken: once the last verified checkpoint is older than MaxAge, not ready.
	bw.broken.Store(true)
	time.Sleep(maxAge + time.Second)
	if code, b := probe(); code != 503 || !strings.Contains(b, `"rollback_anchor":"fail"`) {
		t.Fatalf("broken WORM must make the server not ready: %d %s", code, b)
	}
	// Recovery: WORM back, the probe's refresh verifies again.
	bw.broken.Store(false)
	deadline := time.Now().Add(10 * time.Second)
	for {
		code, _ := probe()
		if code == 200 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("did not recover after the WORM came back")
		}
		time.Sleep(500 * time.Millisecond)
	}
}
