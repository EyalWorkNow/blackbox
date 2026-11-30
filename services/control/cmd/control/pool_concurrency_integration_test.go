//go:build integration

// Concurrency, cross-tenant isolation under load, the shared rate limiter
// (two OS processes against one key) and its fail-closed behaviour.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

// Child mode of TestPoolRateLimiterDistributed: a separate OS process with its
// own connection pool takes tokens from the same key, starting at the same
// instant as the parent, and prints how many it got.
func init() {
	if os.Getenv("BB_RL_CHILD") != "1" {
		return
	}
	n, _ := strconv.Atoi(os.Getenv("BB_RL_N"))
	start, _ := strconv.ParseInt(os.Getenv("BB_RL_START"), 10, 64)
	allowed, errs := takeConcurrently(os.Getenv("BB_RL_DSN"), os.Getenv("BB_RL_KEY"), rlLimit, n, time.Unix(0, start))
	fmt.Printf("allowed=%d errors=%d\n", allowed, errs)
	os.Exit(0)
}

var rlLimit = pool.Limit{Burst: 40, Every: time.Hour} // no refill during the test

// takeConcurrently opens its OWN pool (an independent limiter instance) and
// fires n concurrent Takes on key at start.
func takeConcurrently(dsn, key string, l pool.Limit, n int, start time.Time) (allowed, errs int64) {
	ctx := context.Background()
	p, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return 0, int64(n)
	}
	defer p.Close()
	_ = p.Ping(ctx)
	lim := pool.PGLimiter{DB: p, Timeout: 20 * time.Second} // correctness under contention, not latency
	var wg sync.WaitGroup
	time.Sleep(time.Until(start))
	for range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			wait, err := lim.Take(ctx, key, l, true)
			switch {
			case err != nil:
				if atomic.AddInt64(&errs, 1) == 1 {
					fmt.Fprintln(os.Stderr, "limiter error:", err)
				}
			case wait == 0:
				atomic.AddInt64(&allowed, 1)
			}
		}()
	}
	wg.Wait()
	return allowed, errs
}

func TestPoolRateLimiterDistributed(t *testing.T) {
	e := setupE2E(t)
	dsn := e.app.Config().ConnString()
	key := "redeem|sub|" + randUUID()
	const perSide = 60
	start := time.Now().Add(1500 * time.Millisecond)

	child := exec.Command(os.Args[0], "-test.run=^$")
	child.Env = append(os.Environ(), "BB_RL_CHILD=1", "BB_RL_DSN="+dsn, "BB_RL_KEY="+key,
		"BB_RL_N="+strconv.Itoa(perSide), "BB_RL_START="+strconv.FormatInt(start.UnixNano(), 10))
	var out bytes.Buffer
	child.Stdout = &out
	if err := child.Start(); err != nil {
		t.Fatal(err)
	}
	// two more independent instances in this process
	var a1, a2, e1, e2 int64
	var wg sync.WaitGroup
	wg.Add(2)
	go func() { defer wg.Done(); a1, e1 = takeConcurrently(dsn, key, rlLimit, perSide, start) }()
	go func() { defer wg.Done(); a2, e2 = takeConcurrently(dsn, key, rlLimit, perSide, start) }()
	wg.Wait()
	if err := child.Wait(); err != nil {
		t.Fatalf("child: %v %s", err, out.String())
	}
	var ac, ec int64
	if _, err := fmt.Sscanf(strings.TrimSpace(out.String()), "allowed=%d errors=%d", &ac, &ec); err != nil {
		t.Fatalf("child output %q: %v", out.String(), err)
	}
	t.Logf("burst %d, %d attempts: parent instance A allowed %d, B %d, child process %d (errors %d/%d/%d)",
		rlLimit.Burst, 3*perSide, a1, a2, ac, e1, e2, ec)
	if e1+e2+ec != 0 {
		t.Fatal("limiter errors")
	}
	if total := a1 + a2 + ac; total != int64(rlLimit.Burst) {
		t.Fatalf("global limit violated: %d allowed across instances, burst %d", total, rlLimit.Burst)
	}
	// keys are stored hashed: no subject id or address in the table
	var raw int
	if err := e.owner.QueryRow(context.Background(), `SELECT count(*) FROM pool.rate_buckets WHERE position(convert_to($1, 'UTF8') IN key) > 0`, key).Scan(&raw); err != nil || raw != 0 {
		t.Fatalf("raw key stored (%d, %v)", raw, err)
	}
}

// rawDo is a goroutine-safe request (no t.Fatal); tokens must be prefetched.
func (e *e2e) rawDo(srv, tok, method, path string, body any, hdr ...string) (int, map[string]any) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequest(method, srv+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if tok != "" {
		req.Header.Set("Authorization", "Bearer "+tok)
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return 0, nil
	}
	defer res.Body.Close()
	var m map[string]any
	_ = json.NewDecoder(res.Body).Decode(&m)
	return res.StatusCode, m
}

func TestPoolLimiterFailsClosed(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, ws := e.provision(t, "acme", "acme-admin")
	room := e.do(t, "acme-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": ws, "name": "r", "template": "empty", "nda_required": false})
	e.want(t, room, 201, "")
	inv := e.do(t, "acme-admin", "POST", "/v1/rooms/"+room.str("id")+"/invitations", map[string]any{"email": "investor-one@example.test", "expires_in_hours": 1})
	e.want(t, e.do(t, "investor-one", "POST", "/v1/invitations/redeem", map[string]any{"token": inv.str("token"), "accept_nda": false}), 200, "")
	inv2 := e.do(t, "acme-admin", "POST", "/v1/rooms/"+room.str("id")+"/invitations", map[string]any{"email": "investor-two@example.test", "expires_in_hours": 1})

	down, err := pgxpool.New(ctx, e.app.Config().ConnString())
	if err != nil {
		t.Fatal(err)
	}
	down.Close() // every Take now fails: the limiter database is unreachable
	v, err := auth.NewVerifier(ctx, auth.Config{Issuer: e.idp.Issuer(), Audience: "bb-control", AllowedAZP: []string{"bb-portal", "bb-desktop"}})
	if err != nil {
		t.Fatal(err)
	}
	svc := &pool.Service{DB: e.svc.DB, Scoper: e.svc.Scoper, Verifier: v, CursorKey: e.svc.CursorKey, Log: quiet, StepUp: e.svc.StepUp,
		Life: e.svc.Life, Limiter: pool.PGLimiter{DB: down}}
	srv := httptest.NewServer(Routes(quiet, svc.Register))
	defer srv.Close()
	main := e.srv
	e.srv = srv
	defer func() { e.srv = main }()

	r := e.do(t, "investor-two", "POST", "/v1/invitations/redeem", map[string]any{"token": inv2.str("token"), "accept_nda": false})
	e.want(t, r, 503, "DEPENDENCY_UNAVAILABLE")                                                                         // sensitive: fail closed
	e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms", nil, pool.TenantHeader, acme), 503, "DEPENDENCY_UNAVAILABLE") // guest access: fail closed
	if st, _ := e.rawDo(srv.URL, e.token(t, "acme-admin"), "GET", "/v1/rooms", nil); st != 200 {                        // members are not guest-limited
		t.Fatalf("member request with the limiter down: %d", st)
	}
	e.want(t, e.do(t, "raw:garbage", "GET", "/v1/rooms", nil), 401, "AUTH_REQUIRED") // auth-failure limit fails open
	e.srv = main
	e.want(t, e.do(t, "investor-two", "POST", "/v1/invitations/redeem", map[string]any{"token": inv2.str("token"), "accept_nda": false}), 200, "") // not consumed by the refusal
}

// The actor's membership is share-locked for the whole request transaction
// (auth.Load). A removal of that actor therefore waits for the in-flight
// request, and every change the request made is BEFORE the removal in the
// ledger; never "removed admin still completes a change afterwards".
func TestPoolRemovalOrderedAfterInFlightChange(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, ws := e.provision(t, "acme", "acme-admin")
	x := e.addMember(t, acme, "acme-analyst", "admin")
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"})
	e.want(t, ds, 201, "")
	as := e.do(t, "acme-admin", "POST", "/v1/assets", map[string]any{"dataset_id": ds.str("id"), "name": "a.pdf", "content_type": "application/pdf",
		"classification": "internal", "tags": []string{}, "provenance": map[string]any{"source": "upload", "note": ""}})
	e.want(t, as, 201, "")
	g := e.do(t, "acme-admin", "POST", "/v1/assets/"+as.str("id")+"/grants", map[string]any{"membership_id": x, "actions": []string{"metadata"}})
	e.want(t, g, 201, "")
	subX := e.subject(t, "acme-analyst")

	done := make(chan error, 1)
	err := e.sc.InTenant(ctx, e.app, acme, func(tx pgx.Tx) error {
		m, err := auth.Load(ctx, tx, acme, subX) // X's request has authorized itself
		if err != nil {
			return err
		}
		go func() {
			_, err := e.svc.Life.Op(ctx, acme, ledger.MembershipState, m.MembershipID, "removed")
			done <- err
		}()
		select {
		case err := <-done:
			t.Errorf("removal did not wait for the in-flight request (err %v)", err)
			done <- err
		case <-time.After(700 * time.Millisecond):
		}
		_, err = e.svc.Life.OpTx(ctx, tx, acme, ledger.GrantRevoke, g.str("id"), "")
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("removal never completed")
	}
	seq := func(target, kind string) (s int64) {
		t.Helper()
		if err := e.ledger.Pool.QueryRow(ctx, `SELECT seq FROM entries WHERE target_id = $1 AND kind = $2`, target, kind).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	rev, rem := seq(g.str("id"), ledger.GrantRevoke), seq(x, ledger.MembershipState)
	t.Logf("ledger: grant.revoke seq %d, membership removal seq %d", rev, rem)
	if rev > rem {
		t.Fatal("a change by the removed admin is ordered after the removal")
	}
	e.want(t, e.do(t, "acme-analyst", "GET", "/v1/datasets", nil, pool.TenantHeader, acme), 403, "ACCESS_DENIED")
}

func TestPoolConcurrency(t *testing.T) {
	e := setupE2E(t)
	acme, ws := e.provision(t, "acme", "acme-admin")
	globex, gws := e.provision(t, "globex", "globex-admin")
	tok := map[string]string{}
	for _, u := range []string{"acme-admin", "globex-admin", "investor-one", "investor-two"} {
		tok[u] = e.token(t, u)
	}
	mkRoom := func(admin, w string) string {
		r := e.do(t, admin, "POST", "/v1/rooms", map[string]any{"workspace_id": w, "name": "r-" + mustRand(3), "template": "empty", "nda_required": false})
		e.want(t, r, 201, "")
		return r.str("id")
	}
	invite := func(admin, room, email string) (id, token string) {
		r := e.do(t, admin, "POST", "/v1/rooms/"+room+"/invitations", map[string]any{"email": email, "expires_in_hours": 1})
		e.want(t, r, 201, "")
		return r.str("id"), r.str("token")
	}

	t.Run("revoke vs redeem of one invitation: exactly one wins", func(t *testing.T) {
		room := mkRoom("acme-admin", ws)
		for i := range 8 {
			id, tk := invite("acme-admin", room, "investor-two@example.test")
			var rs, vs int
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				rs, _ = e.rawDo(e.srv.URL, tok["investor-two"], "POST", "/v1/invitations/redeem", map[string]any{"token": tk, "accept_nda": false})
			}()
			go func() {
				defer wg.Done()
				vs, _ = e.rawDo(e.srv.URL, tok["acme-admin"], "POST", "/v1/invitations/"+id+"/revoke", nil)
			}()
			wg.Wait()
			if !(rs == 200 && vs == 409) && !(rs == 404 && vs == 200) {
				t.Fatalf("round %d: redeem %d, revoke %d (want exactly one winner)", i, rs, vs)
			}
		}
	})

	t.Run("two invitations, one subject, in parallel: one membership", func(t *testing.T) {
		r1, r2 := mkRoom("acme-admin", ws), mkRoom("acme-admin", ws)
		_, t1 := invite("acme-admin", r1, "investor-one@example.test")
		_, t2 := invite("acme-admin", r2, "investor-one@example.test")
		st := make([]int, 2)
		mem := make([]string, 2)
		var wg sync.WaitGroup
		for i, tk := range []string{t1, t2} {
			wg.Add(1)
			go func() {
				defer wg.Done()
				var b map[string]any
				st[i], b = e.rawDo(e.srv.URL, tok["investor-one"], "POST", "/v1/invitations/redeem", map[string]any{"token": tk, "accept_nda": false})
				mem[i], _ = b["membership_id"].(string)
			}()
		}
		wg.Wait()
		for i, tk := range []string{t1, t2} {
			if st[i] == 409 { // lost the race to create the membership: retry is safe (nothing consumed)
				var b map[string]any
				st[i], b = e.rawDo(e.srv.URL, tok["investor-one"], "POST", "/v1/invitations/redeem", map[string]any{"token": tk, "accept_nda": false})
				mem[i], _ = b["membership_id"].(string)
			}
		}
		if st[0] != 200 || st[1] != 200 || mem[0] != mem[1] || mem[0] == "" {
			t.Fatalf("statuses %v memberships %v", st, mem)
		}
		var n int
		_ = e.sc.InTenant(context.Background(), e.owner, acme, func(tx pgx.Tx) error {
			return tx.QueryRow(context.Background(), `SELECT count(*) FROM bb.memberships WHERE subject_id = $1`, e.subject(t, "investor-one")).Scan(&n)
		})
		if n != 1 {
			t.Fatalf("%d memberships", n)
		}
	})

	t.Run("guest revocation under concurrent guest reads: no read that starts after the revoke succeeds", func(t *testing.T) {
		room := mkRoom("acme-admin", ws)
		_, tk := invite("acme-admin", room, "investor-one@example.test")
		red := e.do(t, "investor-one", "POST", "/v1/invitations/redeem", map[string]any{"token": tk, "accept_nda": false})
		e.want(t, red, 200, "")
		var revokedAt atomic.Int64
		var late atomic.Int64
		stop := make(chan struct{})
		var wg sync.WaitGroup
		for range 6 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				for {
					select {
					case <-stop:
						return
					default:
					}
					began := time.Now().UnixNano()
					st, _ := e.rawDo(e.srv.URL, tok["investor-one"], "GET", "/v1/rooms/"+room, nil, pool.TenantHeader, acme)
					if ra := revokedAt.Load(); ra != 0 && began > ra && st == 200 {
						late.Add(1)
					}
				}
			}()
		}
		time.Sleep(200 * time.Millisecond)
		st, _ := e.rawDo(e.srv.URL, tok["acme-admin"], "POST", "/v1/rooms/"+room+"/guests/"+red.str("membership_id")+"/revoke", nil)
		revokedAt.Store(time.Now().UnixNano())
		time.Sleep(300 * time.Millisecond)
		close(stop)
		wg.Wait()
		if st != 200 || late.Load() != 0 {
			t.Fatalf("revoke %d; %d reads after the revoke still succeeded", st, late.Load())
		}
	})

	t.Run("two tenants in parallel on shared connections: no cross-tenant row ever visible", func(t *testing.T) {
		type tenantCase struct{ user, tenant, ws string }
		cases := []tenantCase{{"acme-admin", acme, ws}, {"globex-admin", globex, gws}}
		created := map[string]*sync.Map{acme: {}, globex: {}}
		var bad atomic.Int64
		var wg sync.WaitGroup
		for _, c := range cases {
			for w := range 6 {
				wg.Add(1)
				go func() {
					defer wg.Done()
					for i := range 8 {
						st, b := e.rawDo(e.srv.URL, tok[c.user], "POST", "/v1/datasets", map[string]any{"workspace_id": c.ws, "name": fmt.Sprintf("d-%d-%d-%s", w, i, mustRand(2))})
						if st != 201 {
							bad.Add(1)
							continue
						}
						created[c.tenant].Store(b["id"], true)
						st, b = e.rawDo(e.srv.URL, tok[c.user], "GET", "/v1/datasets", nil)
						items, _ := b["items"].([]any)
						for _, it := range items {
							id := it.(map[string]any)["id"]
							other := acme
							if c.tenant == acme {
								other = globex
							}
							if _, foreign := created[other].Load(id); foreign || st != 200 {
								bad.Add(1)
							}
						}
					}
				}()
			}
		}
		wg.Wait()
		if bad.Load() != 0 {
			t.Fatalf("%d failures or cross-tenant rows", bad.Load())
		}
		for _, c := range cases {
			n := 0
			created[c.tenant].Range(func(_, _ any) bool { n++; return true })
			r := e.do(t, c.user, "GET", "/v1/datasets", nil)
			if got := len(r.items()); got != n {
				t.Fatalf("%s lists %d datasets, created %d", c.tenant, got, n)
			}
		}
	})
}
