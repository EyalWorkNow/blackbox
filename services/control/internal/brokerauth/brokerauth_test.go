package brokerauth

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
	sb "github.com/EyalWorkNow/blackbox/services/secretsbroker"
)

const tA = "a0000000-0000-4000-8000-00000000000a"

type memStore struct{}

func (memStore) CreateRequest(context.Context, supervisor.ApprovalRequest) error { return nil }
func (memStore) RegisterCapability(context.Context, string) error                { return nil }

// memOnline mirrors sup.consume / sup.mint_identity counters in memory. The
// atomic, revocation-aware versions are tested against PostgreSQL in
// f1_bao_test.go.
type memOnline struct {
	mu         sync.Mutex
	uses, idns map[string]int
	identity   bool // behave as sup.mint_identity
	shared     *memOnline
	calls      int
}

func (m *memOnline) Consume(_ context.Context, c *supervisor.Capability, _ []byte, _ string) error {
	s := m.shared
	s.mu.Lock()
	defer s.mu.Unlock()
	m.calls++
	if !m.identity {
		if s.uses[c.ID] >= c.MaxUses {
			return supervisor.ErrDenied
		}
		s.uses[c.ID]++
		return nil
	}
	if s.idns[c.ID] >= s.uses[c.ID] {
		return supervisor.ErrDenied
	}
	s.idns[c.ID]++
	return nil
}

func (m *memOnline) Deny(context.Context, string, string, string, string) {}

type fixture struct {
	sup    *supervisor.Supervisor
	authz  *Authorizer
	issuer *Issuer
	enf    *memOnline
	idn    *memOnline
}

func newFixture(t *testing.T) *fixture {
	pub, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, sk, _ := ed25519.GenerateKey(rand.Reader)
	shared := &memOnline{uses: map[string]int{}, idns: map[string]int{}}
	shared.shared = shared
	idn := &memOnline{identity: true, shared: shared}
	ts := Tenants{"tenant-a": {ID: tA, IssuerKey: pub}}
	return &fixture{
		sup:    &supervisor.Supervisor{ID: "sup", Keys: map[string]ed25519.PrivateKey{tA: priv}, Store: memStore{}, PolicyVersion: 1, MaxTTL: time.Hour},
		authz:  &Authorizer{Tenants: ts, Online: shared, PolicyVersion: 1},
		issuer: &Issuer{Tenants: ts, Online: idn, PolicyVersion: 1, AgentKey: sk, Iss: "i", Aud: "openbao", TTL: time.Minute},
		enf:    shared, idn: idn,
	}
}

func (f *fixture) cap(t *testing.T, subject string, scope ...string) []byte {
	tok, _, err := f.sup.Issue(context.Background(), supervisor.Spec{Tenant: tA, Subject: subject, Operation: Operation,
		Scope: scope, TTL: time.Minute, MaxUses: 1}, "")
	if err != nil {
		t.Fatal(err)
	}
	return []byte(tok)
}

var (
	w1  = sb.Workload{Role: sb.RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "reporting"}
	w2  = sb.Workload{Role: sb.RoleAgentOp, Tenant: "tenant-a", Agent: "agent-2", DB: "reporting"}
	w1k = sb.Workload{Role: sb.RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", KV: "billing-token"}
	q   = sb.Request{Op: sb.OpDBQuery, Target: "reporting", Query: "count_orders"}
)

func TestIssuerBindsJWTToVerifiedCapability(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	res := sb.Resource(w1, q)
	g := sb.Grant{Cap: f.cap(t, "agent-1", res), Op: sb.OpDBQuery, Resource: res}
	if _, err := f.issuer.Token(ctx, w1, g); err == nil {
		t.Fatal("identity minted before the broker consumed the capability")
	}
	if err := f.authz.Verify(ctx, g); err != nil {
		t.Fatal(err)
	}
	jwt, err := f.issuer.Token(ctx, w1, g)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := base64.RawURLEncoding.DecodeString(strings.Split(jwt, ".")[1])
	var c map[string]any
	_ = json.Unmarshal(raw, &c)
	if c["bb_resource"] != res || c["bb_tenant_id"] != tA || c["agent"] != "agent-1" || c["db"] != "reporting" {
		t.Fatalf("claims %v", c)
	}
	if _, err := f.issuer.Token(ctx, w1, g); err == nil {
		t.Fatal("second identity for one use")
	}
}

// The broker may not name a workload other than the capability's: refused
// before the online step, so the consumed use keeps its one identity.
func TestIssuerRefusesConfusedDeputyBeforeOnline(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	res := sb.Resource(w1, q)
	g := sb.Grant{Cap: f.cap(t, "agent-1", res), Op: sb.OpDBQuery, Resource: res}
	if err := f.authz.Verify(ctx, g); err != nil {
		t.Fatal(err)
	}
	before := f.idn.calls
	for _, w := range []sb.Workload{w2, w1k, {Role: sb.RoleAgentOp, Tenant: "tenant-b", Agent: "agent-1", DB: "reporting"}} {
		if _, err := f.issuer.Token(ctx, w, g); !errors.Is(err, ErrDenied) {
			t.Errorf("workload %+v: %v", w, err)
		}
	}
	if f.idn.calls != before {
		t.Fatal("mismatched workload reached the online step")
	}
	if _, err := f.issuer.Token(ctx, w1, g); err != nil {
		t.Fatalf("own scope afterwards: %v", err)
	}
}

func TestIssuerRoles(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	if _, err := f.issuer.Token(ctx, sb.Workload{Role: sb.RoleRotator}, sb.Grant{}); !errors.Is(err, ErrDenied) {
		t.Errorf("rotator: %v", err)
	}
	la := sb.Workload{Role: sb.RoleLeaseAdmin}
	if _, err := f.issuer.Token(ctx, la, sb.Grant{}); !errors.Is(err, ErrDenied) {
		t.Errorf("lease-admin without an operator signer: %v", err)
	}
	// The operator signer may not reuse the agent key.
	f.issuer.Ops = &sb.JWTIssuer{Key: f.issuer.AgentKey, Issuer: "i", Audience: "openbao", TTL: time.Minute}
	if _, err := f.issuer.Token(ctx, la, sb.Grant{}); !errors.Is(err, ErrDenied) {
		t.Errorf("lease-admin signed with the agent key: %v", err)
	}
	_, ops, _ := ed25519.GenerateKey(rand.Reader)
	var logs strings.Builder
	f.issuer.Ops, f.issuer.LeaseAdminPerMinute, f.issuer.Log = &sb.JWTIssuer{Key: ops, Issuer: "i", Audience: "openbao", TTL: time.Minute}, 2, &logs
	for i := 0; i < 2; i++ {
		if _, err := f.issuer.Token(ctx, la, sb.Grant{}); err != nil {
			t.Fatalf("lease-admin %d: %v", i, err)
		}
	}
	if _, err := f.issuer.Token(ctx, la, sb.Grant{}); !errors.Is(err, ErrDenied) {
		t.Errorf("third lease-admin within a minute (limit 2): %v", err)
	}
	if strings.Count(logs.String(), `"decision":"issue"`) != 2 || !strings.Contains(logs.String(), `"decision":"deny"`) {
		t.Errorf("operator issuance not logged: %s", logs.String())
	}
}

// The agent JWT TTL is capped at 60 s; a misconfigured issuer refuses before
// spending a consumed use.
func TestIssuerTTLCap(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	res := sb.Resource(w1, q)
	g := sb.Grant{Cap: f.cap(t, "agent-1", res), Op: sb.OpDBQuery, Resource: res}
	if err := f.authz.Verify(ctx, g); err != nil {
		t.Fatal(err)
	}
	f.issuer.TTL = 61 * time.Second
	if _, err := f.issuer.Token(ctx, w1, g); !errors.Is(err, ErrDenied) || f.idn.calls != 0 {
		t.Fatalf("TTL 61s: err=%v online calls=%d", err, f.idn.calls)
	}
	f.issuer.TTL = sb.MaxJWTTTL
	if _, err := f.issuer.Token(ctx, w1, g); err != nil {
		t.Fatalf("use was spent by the refused request: %v", err)
	}
}

// The issuer socket accepts only the configured broker uid, and the broker
// accepts only the configured issuer uid as the server.
func TestIssuerSocketPeerCheck(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	dir, err := os.MkdirTemp("/tmp", "bbid")
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(dir)
	me := os.Getuid()
	_, opsKey, _ := ed25519.GenerateKey(rand.Reader)
	f.issuer.Ops = &sb.JWTIssuer{Key: opsKey, Issuer: "i", Audience: "openbao", TTL: time.Minute}
	la := sb.Workload{Role: sb.RoleLeaseAdmin} // needs no capability: shows whether the connection is served
	serve := func(path string, brokerUID int) func() {
		l, err := Socket{Path: path, BrokerUID: brokerUID, GID: -1, AllowSameUID: true}.Listen()
		if err != nil {
			t.Fatal(err)
		}
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o660 {
			t.Errorf("socket mode %v, want 0660", fi.Mode().Perm())
		}
		srv := &http.Server{Handler: Server(f.issuer)}
		go func() { _ = srv.Serve(l) }()
		return func() { _ = srv.Close() }
	}
	for _, tc := range []struct {
		name                 string
		brokerUID, issuerUID int
		want                 bool
	}{
		{"server expects another broker uid", me + 1, me, false},
		{"client expects another issuer uid", me, me + 1, false},
		{"both match", me, me, true},
	} {
		path := filepath.Join(dir, fmt.Sprintf("s-%d-%d", tc.brokerUID, tc.issuerUID))
		stop := serve(path, tc.brokerUID)
		_, err := sb.SocketIdentity{Path: path, IssuerUID: tc.issuerUID, Timeout: 2 * time.Second}.Token(ctx, la, sb.Grant{})
		if (err == nil) != tc.want {
			t.Errorf("%s: err=%v", tc.name, err)
		}
		stop()
	}
	if _, err := (sb.SocketIdentity{Path: filepath.Join(dir, "x")}).Token(ctx, la, sb.Grant{}); err == nil {
		t.Error("client without a configured issuer uid connected")
	}
	// Agent-op through the socket: same binding as in process.
	path := filepath.Join(dir, "agent")
	stop := serve(path, me)
	res := sb.Resource(w1, q)
	g := sb.Grant{Cap: f.cap(t, "agent-1", res), Op: sb.OpDBQuery, Resource: res}
	if err := f.authz.Verify(ctx, g); err != nil {
		t.Fatal(err)
	}
	cli := sb.SocketIdentity{Path: path, IssuerUID: me}
	if _, err := cli.Token(ctx, w2, g); err == nil {
		t.Error("confused deputy over the socket")
	}
	if _, err := cli.Token(ctx, w1, g); err != nil {
		t.Errorf("own scope over the socket: %v", err)
	}
	// A live socket is never replaced; a stale socket of ours is.
	if _, err := (Socket{Path: path, BrokerUID: me, GID: -1, AllowSameUID: true}).Listen(); err == nil {
		t.Error("socket path of a live issuer replaced")
	}
	stop()
	if l, err := (Socket{Path: path, BrokerUID: me, GID: -1, AllowSameUID: true}).Listen(); err != nil {
		t.Errorf("stale socket not replaced: %v", err)
	} else {
		_ = l.Close()
	}
	// A regular file at the path is never removed.
	plain := filepath.Join(dir, "plain")
	_ = os.WriteFile(plain, []byte("x"), 0o600)
	if _, err := (Socket{Path: plain, BrokerUID: me, GID: -1, AllowSameUID: true}).Listen(); err == nil {
		t.Error("regular file at the socket path replaced")
	}
	// The socket directory must not be accessible to others.
	open, _ := os.MkdirTemp("/tmp", "bbidopen")
	defer os.RemoveAll(open)
	_ = os.Chmod(open, 0o755)
	if _, err := (Socket{Path: filepath.Join(open, "s"), BrokerUID: me, GID: -1, AllowSameUID: true}).Listen(); err == nil {
		t.Error("socket in a world-accessible directory")
	}
}

func TestCheckBrokerUID(t *testing.T) {
	for _, tc := range []struct {
		broker, issuer int
		allow, ok      bool
	}{{0, 1000, false, false}, {0, 1000, true, false}, {1000, 1000, false, false}, {1000, 1000, true, true}, {1001, 1000, false, true}} {
		if err := CheckBrokerUID(tc.broker, tc.issuer, tc.allow); (err == nil) != tc.ok {
			t.Errorf("%+v: %v", tc, err)
		}
	}
	if _, err := (Socket{Path: "/tmp/never", BrokerUID: os.Getuid(), GID: -1}).Listen(); err == nil {
		t.Error("same uid accepted without AllowSameUID")
	}
}

func TestLoadPrivateKeyRefusesLoosePermissions(t *testing.T) {
	_, k, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	path := filepath.Join(t.TempDir(), "agent.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o640); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPrivateKey(path); err == nil {
		t.Error("group-readable key accepted")
	}
	_ = os.Chmod(path, 0o600)
	got, err := LoadPrivateKey(path)
	if err != nil || !got.Equal(k) {
		t.Fatalf("0600 key: %v", err)
	}
}

func TestAuthorizerChecks(t *testing.T) {
	f, ctx := newFixture(t), context.Background()
	res1, res2 := sb.Resource(w1, q), sb.Resource(w2, q)
	for name, g := range map[string]sb.Grant{
		"no capability":         {Op: sb.OpDBQuery, Resource: res1},
		"agent-1 cap, agent-2":  {Cap: f.cap(t, "agent-1", "tenant-a/"), Op: sb.OpDBQuery, Resource: res2},
		"agent-2 cap, agent-1":  {Cap: f.cap(t, "agent-2", res1), Op: sb.OpDBQuery, Resource: res1},
		"op mismatch":           {Cap: f.cap(t, "agent-1", res1), Op: sb.OpHTTPCall, Resource: res1},
		"unserved tenant":       {Cap: f.cap(t, "agent-1", "tenant-b/"), Op: sb.OpDBQuery, Resource: sb.Resource(sb.Workload{Tenant: "tenant-b", Agent: "agent-1", DB: "reporting"}, q)},
		"non-canonical":         {Cap: f.cap(t, "agent-1", "tenant-a/"), Op: sb.OpDBQuery, Resource: strings.Replace(res1, "/db/", "/db//", 1)},
		"exact scope as prefix": {Cap: f.cap(t, "agent-1", "tenant-a/agent-1/db/reporting"), Op: sb.OpDBQuery, Resource: res1},
	} {
		if err := f.authz.Verify(ctx, g); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
