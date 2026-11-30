package secretsbroker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

// grantAuthorizer is the test Authorizer: a capability is an opaque random
// string granted for exactly one (operation, resource) and a number of uses.
// It stands in for the Security Supervisor's Verify.
type grantAuthorizer struct {
	mu     sync.Mutex
	grants map[string]*grant
}

type grant struct {
	op, resource string
	uses         int
}

var errDenied = errors.New("denied")

func newGrants() *grantAuthorizer { return &grantAuthorizer{grants: map[string]*grant{}} }

// Grant returns a fresh single-use capability for op on resource.
func (g *grantAuthorizer) Grant(op, resource string) []byte {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	c := base64.RawURLEncoding.EncodeToString(b)
	g.mu.Lock()
	g.grants[c] = &grant{op, resource, 1}
	g.mu.Unlock()
	return []byte(c)
}

func (g *grantAuthorizer) Verify(_ context.Context, gt Grant) error {
	g.mu.Lock()
	defer g.mu.Unlock()
	gr := g.grants[string(gt.Cap)]
	if gr == nil || gr.op != gt.Op || gr.resource != gt.Resource || gr.uses < 1 {
		return errDenied
	}
	gr.uses--
	return nil
}

// countingIdentity fails the test's expectations if the broker asks for an
// identity token before authorization succeeded.
type countingIdentity struct {
	mu sync.Mutex
	n  int
}

func (c *countingIdentity) Token(context.Context, Workload, Grant) (string, error) {
	c.mu.Lock()
	c.n++
	c.mu.Unlock()
	return "", errors.New("unit: no identity")
}

// resOf is Resource for the registries used in these tests: an http.call
// target uses the KV secret "billing-token".
func resOf(tenant, agent string, r Request) string {
	w := Workload{Role: RoleAgentOp, Tenant: tenant, Agent: agent, DB: r.Target}
	if r.Op == OpHTTPCall {
		w.DB, w.KV = "", "billing-token"
	}
	return Resource(w, r)
}

// testIssuer stands in for the capability-verifying issuer
// (brokerauth.Issuer, which cannot be imported here): it binds agent-op JWTs
// to a made-up capability id WITHOUT verifying anything. These package tests
// exercise the broker and OpenBao; the F1 binding is tested in brokerauth.
type testIssuer struct {
	*JWTIssuer                    // operator key (auth/jwt)
	agent      ed25519.PrivateKey // agent key (auth/jwt-agent); stands in for brokerauth's key
}

func newCapID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	h := fmt.Sprintf("%x", b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func (i testIssuer) Token(ctx context.Context, w Workload, g Grant) (string, error) {
	if w.Role != RoleAgentOp {
		return i.JWTIssuer.Token(ctx, w, g)
	}
	now := time.Now()
	c, err := AgentClaims(w, newCapID(), "", g.Op, g.Resource, i.Issuer, i.Audience, MaxJWTTTL, now, now.Add(time.Minute))
	if err != nil {
		return "", err
	}
	return SignJWT(i.agent, c)
}

func unitBroker(t *testing.T) (*Broker, *grantAuthorizer, *countingIdentity, *bytes.Buffer) {
	t.Helper()
	g, id, logs := newGrants(), &countingIdentity{}, &bytes.Buffer{}
	b, err := New(Config{
		BaoAddr: "http://127.0.0.1:1", JWTMountAccessor: "acc-jwt", Identity: id, Authz: g, Log: logs, AllowInsecureTransport: true,
		Agents: map[string]Agent{
			"agent-1": {Tenant: "tenant-a", DBs: map[string]bool{"reporting": true}, HTTP: map[string]bool{"billing": true}},
			"agent-2": {Tenant: "tenant-a", DBs: map[string]bool{"reporting": true}},
			"agent-9": {Tenant: "tenant-b", DBs: map[string]bool{"reporting": true}},
		},
		DBs: map[string]DBTarget{
			"tenant-a/reporting": {DSN: "postgres://127.0.0.1:1/x", Queries: map[string]string{"count_orders": "SELECT 1"}},
			"tenant-b/reporting": {DSN: "postgres://127.0.0.1:1/x", Queries: map[string]string{"count_orders": "SELECT 1"}},
		},
		HTTP: map[string]HTTPTarget{"tenant-a/billing": {URL: "http://127.0.0.1:1/", Secret: "billing-token"}},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b, g, id, logs
}

// Every check that must deny BEFORE the broker obtains any identity or
// contacts the vault. Reaching the identity source would show up as n > 0.
func TestDeniedBeforeIdentity(t *testing.T) {
	b, g, id, logs := unitBroker(t)
	q := Request{Op: OpDBQuery, Target: "reporting", Query: "count_orders"}
	with := func(r Request, c []byte) Request { r.Cap = c; return r }
	resA1 := resOf("tenant-a", "agent-1", q)
	cases := []struct {
		name  string
		agent string
		req   Request
		want  error
	}{
		{"unknown agent", "agent-x", with(q, g.Grant(OpDBQuery, resA1)), ErrTerminated},
		{"raw kv read is not an operation", "agent-1", Request{Op: "kv.read", Target: "billing-token", Cap: g.Grant("kv.read", "x")}, ErrUnknownOp},
		{"dynamic creds hand-out is not an operation", "agent-1", Request{Op: "database.creds", Target: "reporting", Cap: g.Grant("database.creds", "x")}, ErrUnknownOp},
		{"db target not assigned", "agent-1", with(Request{Op: OpDBQuery, Target: "payroll", Query: "count_orders"}, g.Grant(OpDBQuery, "x")), ErrTarget},
		{"http target not assigned", "agent-2", with(Request{Op: OpHTTPCall, Target: "billing"}, g.Grant(OpHTTPCall, "x")), ErrTarget},
		{"free SQL", "agent-1", with(Request{Op: OpDBQuery, Target: "reporting", Query: "SELECT * FROM tenant_b.orders"}, g.Grant(OpDBQuery, "x")), ErrQuery},
		{"no capability", "agent-1", q, ErrUnauthorized},
		{"forged capability", "agent-1", with(q, []byte("made-up")), ErrUnauthorized},
		{"capability for another agent", "agent-1", with(q, g.Grant(OpDBQuery, resOf("tenant-a", "agent-2", q))), ErrUnauthorized},
		{"capability for another tenant", "agent-1", with(q, g.Grant(OpDBQuery, resOf("tenant-b", "agent-1", q))), ErrUnauthorized},
		{"capability for another operation", "agent-1", with(q, g.Grant(OpHTTPCall, resA1)), ErrUnauthorized},
		{"capability for other arguments", "agent-1", with(Request{Op: OpDBQuery, Target: "reporting", Query: "count_orders", Args: []string{"1"}}, g.Grant(OpDBQuery, resA1)), ErrUnauthorized},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := b.Do(context.Background(), tc.agent, tc.req); !errors.Is(err, tc.want) {
				t.Fatalf("got %v, want %v", err, tc.want)
			}
		})
	}
	if id.n != 0 {
		t.Fatalf("identity requested %d times before authorization", id.n)
	}
	// Positive control: a valid capability passes authorization and reaches
	// the identity source (which fails in this unit test).
	if _, err := b.Do(context.Background(), "agent-1", with(q, g.Grant(OpDBQuery, resA1))); !errors.Is(err, ErrBackend) || id.n != 1 {
		t.Fatalf("valid capability: err=%v identity calls=%d", err, id.n)
	}
	// Terminated agent is refused even with a valid capability.
	_ = b.Terminate(context.Background(), "agent-2")
	if _, err := b.Do(context.Background(), "agent-2", with(q, g.Grant(OpDBQuery, resOf("tenant-a", "agent-2", q)))); !errors.Is(err, ErrTerminated) {
		t.Fatalf("terminated: %v", err)
	}
	if !strings.Contains(logs.String(), `"decision":"deny"`) {
		t.Fatal("no deny decisions logged")
	}
}

func TestResourceArgumentsUnambiguous(t *testing.T) {
	a := resOf("t", "a", Request{Target: "x", Query: "q", Args: []string{"ab", "c"}})
	b := resOf("t", "a", Request{Target: "x", Query: "q", Args: []string{"a", "bc"}})
	if a == b {
		t.Fatal("argument boundaries not bound into the resource")
	}
}

// ParseResource is the strict inverse of Resource: the issuer derives the
// vault scope from it, so anything ambiguous must be refused.
func TestParseResourceStrict(t *testing.T) {
	db := Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "reporting"}
	kv := Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", KV: "billing-token"}
	for _, tc := range []struct {
		w  Workload
		r  Request
		op string
	}{{db, Request{Query: "count_orders", Args: []string{"1"}}, OpDBQuery}, {kv, Request{Target: "billing"}, OpHTTPCall}} {
		res := Resource(tc.w, tc.r)
		w, op, err := ParseResource(res)
		if err != nil || w != tc.w || op != tc.op {
			t.Fatalf("round trip %q: %+v %q %v", res, w, op, err)
		}
	}
	h := strings.Repeat("a", 64)
	for _, bad := range []string{
		"tenant-a/agent-1/db/reporting/q",                       // no hash
		"tenant-a/agent-1/db/reporting/q#" + h[:63],             // short hash
		"tenant-a/agent-1/db/reporting/q#" + h + "#" + h,        // two hashes
		"tenant-a/agent-1/db/reporting/q#" + strings.ToUpper(h), // non-canonical hex
		"tenant-a/agent-1/db/reporting#" + h,                    // missing segment
		"tenant-a/agent-1/db/reporting/q/x#" + h,                // extra segment
		"tenant-a/agent-1/db/reporting/#" + h,                   // empty query
		"tenant-a/agent-1/db/../q#" + h,                         // dot segment
		"tenant-a/agent-1/db/reporting/../q#" + h,
		"tenant-a/agent-1/sql/reporting/q#" + h,             // unknown kind
		"tenant-a/agent-1/db/*/q#" + h,                      // glob
		"tenant-a/agent-1/db/{{identity.entity.id}}/q#" + h, // template
		"tenant-a/Agent-1/db/reporting/q#" + h,              // upper case
		"/agent-1/db/reporting/q#" + h,                      // empty tenant
		"tenant-a/agent-1/kv/billing-token/Billing#" + h,
		"tenant-a/agent-1/db/reporting/q\x00#" + h,
	} {
		if w, op, err := ParseResource(bad); err == nil {
			t.Errorf("accepted %q as %+v %q", bad, w, op)
		}
	}
}

func TestHandlerRejectsUnknownFields(t *testing.T) {
	b, _, _, _ := unitBroker(t)
	srv := httptest.NewServer(b.Handler("agent-1"))
	defer srv.Close()
	for _, body := range []string{
		`{"op":"http.call","target":"billing","url":"http://attacker.example/"}`,
		`{"op":"db.query","target":"reporting","sql":"SELECT 1"}`,
		`{"op":"db.query","target":"reporting","tenant":"tenant-b"}`,
		`not json`,
	} {
		resp, err := http.Post(srv.URL, "application/json", strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s -> %d, want 400", body, resp.StatusCode)
		}
	}
}

func TestWorkloadValidation(t *testing.T) {
	for _, w := range []Workload{
		{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1"},                                       // no scope
		{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "reporting", KV: "billing-token"}, // two scopes
		{Role: RoleAgentOp, Tenant: "tenant-a/../tenant-b", Agent: "agent-1", DB: "reporting"},
		{Role: RoleAgentOp, Tenant: "*", Agent: "agent-1", DB: "reporting"},
		{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "+", DB: "reporting"},
		{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "{{identity.entity.id}}"},
		{Role: RoleAgentOp, Tenant: "Tenant-A", Agent: "agent-1", DB: "reporting"},
		{Role: RoleLeaseAdmin, Tenant: "tenant-a"},
		{Role: "root"},
	} {
		if w.Validate() == nil {
			t.Errorf("accepted %+v", w)
		}
	}
	if err := (Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "reporting"}).Validate(); err != nil {
		t.Fatal(err)
	}
}

func TestAgentClaimsBinding(t *testing.T) {
	now := time.Unix(1_800_000_000, 0)
	w := Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "reporting"}
	res := Resource(w, Request{Query: "q"})
	capID := newCapID()
	c, err := AgentClaims(w, capID, "t-uuid", OpDBQuery, res, "i", "openbao", MaxJWTTTL, now, now.Add(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	if c["sub"] != "tenant-a/agent-1/db/reporting" || c["bb_role"] != RoleAgentDB || c["db"] != "reporting" || c["kv"] != nil ||
		c["bb_cap"] != capID || c["bb_op"] != OpDBQuery || c["bb_resource"] != res || c["bb_tenant_id"] != "t-uuid" ||
		!strings.HasPrefix(c["jti"].(string), capID+".") || c["exp"] != now.Add(MaxJWTTTL).Unix() {
		t.Fatalf("claims %v", c)
	}
	if c, _ := AgentClaims(w, capID, "", OpDBQuery, res, "i", "a", MaxJWTTTL, now, now.Add(10*time.Second)); c["exp"] != now.Add(10*time.Second).Unix() {
		t.Fatalf("JWT exp %v outlives the capability", c["exp"])
	}
	type args struct {
		capID, op, res string
		ttl            time.Duration
		notAfter       time.Time
	}
	good := args{capID, OpDBQuery, res, MaxJWTTTL, now.Add(time.Hour)}
	mut := func(f func(*args)) args { a := good; f(&a); return a }
	for name, a := range map[string]args{
		"no capability id":    mut(func(a *args) { a.capID = "" }),
		"capability id shape": mut(func(a *args) { a.capID = "----" }),
		"no expiry":           mut(func(a *args) { a.notAfter = time.Time{} }),
		"expired capability":  mut(func(a *args) { a.notAfter = now }),
		"ttl above 60s":       mut(func(a *args) { a.ttl = 61 * time.Second }),
		"other agent resource": mut(func(a *args) {
			a.res = Resource(Workload{Tenant: "tenant-a", Agent: "agent-2", DB: "reporting"}, Request{Query: "q"})
		}),
		"other scope resource": mut(func(a *args) {
			a.res = Resource(Workload{Tenant: "tenant-a", Agent: "agent-1", KV: "billing-token"}, Request{Target: "x"})
		}),
		"op mismatch": mut(func(a *args) { a.op = OpHTTPCall }),
	} {
		if _, err := AgentClaims(w, a.capID, "", a.op, a.res, "i", "a", a.ttl, now, a.notAfter); err == nil {
			t.Errorf("%s: claims built", name)
		}
	}
}

// The shipped JWTIssuer signs operator identities only, with TTL <= 60 s.
func TestJWTIssuerOperatorOnly(t *testing.T) {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	iss := &JWTIssuer{Key: priv, Issuer: "blackbox-supervisor", Audience: "openbao", TTL: MaxJWTTTL}
	w := Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "reporting"}
	if _, err := iss.Token(context.Background(), w, Grant{Op: OpDBQuery, Resource: Resource(w, Request{Query: "q"})}); !errors.Is(err, ErrUnbound) {
		t.Fatalf("JWTIssuer signed an agent-op JWT: %v", err)
	}
	tok, err := iss.Token(context.Background(), Workload{Role: RoleLeaseAdmin}, Grant{})
	if err != nil {
		t.Fatal(err)
	}
	p := strings.Split(tok, ".")
	sig, _ := base64.RawURLEncoding.DecodeString(p[2])
	if len(p) != 3 || !ed25519.Verify(pub, []byte(p[0]+"."+p[1]), sig) {
		t.Fatal("signature does not verify")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(p[1])
	var c map[string]any
	_ = json.Unmarshal(raw, &c)
	if c["bb_role"] != RoleLeaseAdmin || c["exp"].(float64)-c["iat"].(float64) != 60 || c["bb_cap"] != nil {
		t.Fatalf("claims %v", c)
	}
	iss.TTL = 61 * time.Second
	if _, err := iss.Token(context.Background(), Workload{Role: RoleLeaseAdmin}, Grant{}); err == nil {
		t.Fatal("TTL above 60 s accepted")
	}
}
