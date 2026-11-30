//go:build integration

package main

import (
	"context"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

// GET /v1/devices reads inside the request transaction (Lifecycle.ListDevicesTx):
// on a 2-connection pool, 16 concurrent listings all succeed (a second
// connection per request would starve the pool). A full page says so (next_after).
func TestPoolDevicesListInRequestTx(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, _ := e.provision(t, "acme", "acme-admin")
	analyst := e.addMember(t, acme, "acme-analyst", "member")
	var devs []string
	for i := range 2 {
		id, _, err := e.svc.Life.EnrollDevice(ctx, acme, analyst, []byte(`{"crv":"P-256","kty":"EC","x":"`+mustRand(16)+`","y":"`+mustRand(16+i)+`"}`))
		if err != nil {
			t.Fatal(err)
		}
		devs = append(devs, id)
	}

	small, err := db.NewPool(ctx, e.app.Config().ConnString()+"&pool_max_conns=2")
	if err != nil {
		t.Fatal(err)
	}
	defer small.Close()
	v, err := auth.NewVerifier(ctx, auth.Config{Issuer: e.idp.Issuer(), Audience: "bb-control", AllowedAZP: []string{"bb-portal", "bb-desktop"}})
	if err != nil {
		t.Fatal(err)
	}
	life := e.svc.Life
	life.Pool = small
	svc := &pool.Service{DB: small, Scoper: e.svc.Scoper, Verifier: v, CursorKey: e.svc.CursorKey, Log: quiet, StepUp: e.svc.StepUp, Life: life,
		Limiter: pool.PGLimiter{DB: small, Timeout: 20 * time.Second}}
	srv := httptest.NewServer(Routes(quiet, svc.Register))
	defer srv.Close()
	tok := e.token(t, "acme-admin")
	var mu sync.Mutex
	got := map[int]int{}
	var wg sync.WaitGroup
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			st, _ := e.rawDo(srv.URL, tok, "GET", "/v1/devices", nil)
			mu.Lock()
			got[st]++
			mu.Unlock()
		}()
	}
	done := make(chan struct{})
	go func() { wg.Wait(); close(done) }()
	select {
	case <-done:
	case <-cctx.Done():
		t.Fatal("device listings hung: pool starvation")
	}
	if got[200] != 16 {
		t.Fatalf("statuses %v, want 16 x 200", got)
	}

	// truncation indicator: a full page carries next_after; the next page continues
	e.svc.DevicePage = 1
	defer func() { e.svc.DevicePage = 0 }()
	p1 := e.do(t, "acme-admin", "GET", "/v1/devices", nil)
	if len(p1.items()) != 1 || p1.str("next_after") == "" {
		t.Fatalf("page 1 %s", p1.raw)
	}
	p2 := e.do(t, "acme-admin", "GET", "/v1/devices?after="+p1.str("next_after"), nil)
	if len(p2.items()) != 1 || p2.items()[0]["id"] == p1.items()[0]["id"] {
		t.Fatalf("page 2 %s", p2.raw)
	}
	e.want(t, e.do(t, "acme-admin", "GET", "/v1/devices?after=nonsense", nil), 400, "INVALID_REQUEST")
}
