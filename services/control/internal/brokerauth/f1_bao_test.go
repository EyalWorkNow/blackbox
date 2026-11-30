//go:build vault

// VAULT F1 integration test: real OpenBao 2.7.3 + PostgreSQL 18.7 (make
// secrets-broker-it). The Security Supervisor's schema runs in a fresh
// database with one login role per supervisor.Role; the broker uses the
// enforcer role, the workload-identity issuer the identity role. The root
// token is used ONLY for provisioning and for steps marked OBSERVATION.
package brokerauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
	sb "github.com/EyalWorkNow/blackbox/services/secretsbroker"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	uuidA = "a0000000-0000-4000-8000-00000000000a"
	uuidB = "b0000000-0000-4000-8000-00000000000b"
	pv    = 3
)

func rh(n int) string { b := make([]byte, n); _, _ = rand.Read(b); return hex.EncodeToString(b) }

type f1Env struct {
	t                         *testing.T
	addr, root, ownerDSN, net string
	hc                        *http.Client
	sup                       *supervisor.Supervisor
	supPool, enfPool, idPool  *pgxpool.Pool
	enfxPool                  *pgxpool.Pool
	idDSN                     string
	agentKey, opsKey          ed25519.PrivateKey
	admin                     supervisor.PGAdmin
	tenants                   Tenants
	issuer                    *Issuer
	jwtAcc                    string
	secrets                   []string
	enfRole, idRole           string
}

func (e *f1Env) call(method, tok, path string, in, out any) int {
	e.t.Helper()
	code, err := sb.Call(context.Background(), e.hc, e.addr, method, tok, path, in, out)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	return code
}

func (e *f1Env) ownerExec(sql string) {
	e.t.Helper()
	c, err := pgx.Connect(context.Background(), e.ownerDSN)
	if err != nil {
		e.t.Fatal(err)
	}
	defer c.Close(context.Background())
	if _, err := c.Exec(context.Background(), sql); err != nil {
		e.t.Fatalf("owner SQL: %v", err)
	}
}

// supSetup creates a fresh database with the supervisor schema and one login
// role per kind, binds the enforcer (broker) and identity (issuer) roles to
// both tenants and creates the Supervisor with one issuer key per tenant.
func (e *f1Env) supSetup() {
	t, ctx := e.t, context.Background()
	super, err := pgx.Connect(ctx, e.ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	dbName, suffix := "bb_f1_"+rh(5), rh(4)
	pass := map[string]string{}
	kinds := map[string]supervisor.Role{"supervisor": supervisor.RoleSupervisor, "enforcer": supervisor.RoleEnforcer,
		"enforcerx": supervisor.RoleEnforcer, "identity": supervisor.RoleIdentity, "admin": supervisor.RoleAdmin}
	for _, r := range []string{"owner", "supervisor", "enforcer", "enforcerx", "identity", "admin"} {
		pass[r] = rh(16)
		if _, err := super.Exec(ctx, fmt.Sprintf("CREATE ROLE bb_%s_%s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS", r, suffix, pass[r])); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := super.Exec(ctx, fmt.Sprintf("CREATE DATABASE %s OWNER bb_owner_%s", dbName, suffix)); err != nil {
		t.Fatal(err)
	}
	dsn := func(r string) string {
		u, _ := url.Parse(e.ownerDSN)
		u.Path, u.User = "/"+dbName, url.UserPassword("bb_"+r+"_"+suffix, pass[r])
		return u.String()
	}
	oc, err := pgx.Connect(ctx, dsn("owner"))
	if err != nil {
		t.Fatal(err)
	}
	defer oc.Close(ctx)
	if err := db.Migrate(ctx, oc); err != nil {
		t.Fatal(err)
	}
	for r, k := range kinds {
		if err := supervisor.Grant(ctx, oc, k, "bb_"+r+"_"+suffix); err != nil {
			t.Fatal(err)
		}
	}
	pool := func(r string) *pgxpool.Pool {
		p, err := pgxpool.New(ctx, dsn(r))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(p.Close)
		return p
	}
	e.supPool, e.enfPool, e.idPool, e.enfxPool = pool("supervisor"), pool("enforcer"), pool("identity"), pool("enforcerx")
	e.idDSN = dsn("identity")
	e.admin = supervisor.PGAdmin{Pool: pool("admin")}
	e.enfRole, e.idRole = "bb_enforcer_"+suffix, "bb_identity_"+suffix
	// The broker's enforcer is bound as 'secrets-broker', the issuer as
	// 'identity'; enforcerx is an ordinary enforcement point of the tenant.
	for role, kind := range map[string]string{e.enfRole: supervisor.BindSecretsBroker, e.idRole: supervisor.BindIdentity,
		"bb_enforcerx_" + suffix: supervisor.BindEnforcer} {
		for _, tn := range []string{uuidA, uuidB} {
			if err := e.admin.BindEnforcerKind(ctx, role, tn, kind); err != nil {
				t.Fatal(err)
			}
		}
	}
	keys := map[string]ed25519.PrivateKey{}
	e.tenants = Tenants{}
	for name, id := range map[string]string{"tenant-a": uuidA, "tenant-b": uuidB} {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		keys[id] = priv
		e.tenants[name] = Tenant{ID: id, IssuerKey: pub}
	}
	e.sup = &supervisor.Supervisor{ID: "supervisor:main", Keys: keys, Store: supervisor.PGSupervisor{Pool: e.supPool},
		PolicyVersion: pv, MaxTTL: time.Hour}
	t.Cleanup(func() {
		_, _ = super.Exec(context.Background(), "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		for r := range pass {
			_, _ = super.Exec(context.Background(), "DROP ROLE IF EXISTS bb_"+r+"_"+suffix)
		}
		super.Close(context.Background())
	})
}

// capFor issues a real Supervisor capability (secret.use) for subject on scope.
func (e *f1Env) capFor(t *testing.T, tenantUUID, subject string, scope []string, ttl time.Duration, uses int) []byte {
	t.Helper()
	tok, _, err := e.sup.Issue(context.Background(), supervisor.Spec{Tenant: tenantUUID, Subject: subject,
		Operation: Operation, Scope: scope, TTL: ttl, MaxUses: uses}, "")
	if err != nil {
		t.Fatalf("issue: %v", err)
	}
	return []byte(tok)
}

func capField(c []byte) (id string, exp int64) {
	p, _, _ := strings.Cut(strings.TrimPrefix(string(c), "bbcap1."), ".")
	raw, _ := base64.RawURLEncoding.DecodeString(p)
	var v struct {
		ID  string `json:"id"`
		Exp int64  `json:"exp"`
	}
	_ = json.Unmarshal(raw, &v)
	return v.ID, v.Exp
}

func capID(c []byte) string { id, _ := capField(c); return id }

func jwtClaims(t *testing.T, jwt string) map[string]any {
	p := strings.Split(jwt, ".")
	if len(p) != 3 {
		t.Fatalf("not a JWS")
	}
	raw, _ := base64.RawURLEncoding.DecodeString(p[1])
	var c map[string]any
	_ = json.Unmarshal(raw, &c)
	return c
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }

// hookAuthz wraps the real Authorizer; after a successful consume it runs
// after (used to revoke or kill while the operation is in flight).
type hookAuthz struct {
	real  *Authorizer
	mu    sync.Mutex
	after func()
}

func (h *hookAuthz) Verify(ctx context.Context, g sb.Grant) error {
	if err := h.real.Verify(ctx, g); err != nil {
		return err
	}
	h.mu.Lock()
	f := h.after
	h.after = nil
	h.mu.Unlock()
	if f != nil {
		f()
	}
	return nil
}

func TestOpenBaoF1CapabilityBoundIdentity(t *testing.T) {
	ctx := context.Background()
	e := &f1Env{t: t, addr: os.Getenv("BLACKBOX_TEST_BAO_ADDR"), root: os.Getenv("BLACKBOX_TEST_BAO_ROOT_TOKEN"),
		ownerDSN: os.Getenv("BLACKBOX_TEST_PG_OWNER_DSN"), net: os.Getenv("BLACKBOX_TEST_PG_NET_ADDR"),
		hc: &http.Client{Timeout: 30 * time.Second}}
	if e.addr == "" || e.root == "" || e.ownerDSN == "" || e.net == "" {
		t.Fatal("BLACKBOX_TEST_BAO_ADDR / _ROOT_TOKEN / BLACKBOX_TEST_PG_OWNER_DSN / _PG_NET_ADDR not set; run `make secrets-broker-it`")
	}
	e.secrets = append(e.secrets, e.root)
	e.supSetup()

	// Tenant data and OpenBao, provisioned only through the shipped code.
	oc, err := pgx.ParseConfig(e.ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	brokDSN := fmt.Sprintf("postgres://%s:%d/%s?sslmode=disable", oc.Host, oc.Port, oc.Database)
	var tenants []sb.ProvisionTenant
	for i, tn := range []string{"tenant-a", "tenant-b"} {
		s, pw := sb.TenantSchema(tn), rh(16)
		e.secrets = append(e.secrets, pw)
		e.ownerExec(fmt.Sprintf(`CREATE SCHEMA %[1]s; CREATE TABLE %[1]s.orders(id int, amount int);
			INSERT INTO %[1]s.orders SELECT g, g*10 FROM generate_series(1, %[2]d) g;`, s, 3+2*i))
		q, err := sb.TenantDBSQL(s, pw)
		if err != nil {
			t.Fatal(err)
		}
		e.ownerExec(q)
		tenants = append(tenants, sb.ProvisionTenant{Tenant: tn, RootUser: "bao_root_" + s, RootPassword: pw,
			ConnectionURL: "postgresql://{{username}}:{{password}}@" + e.net + "/blackbox?sslmode=disable"})
	}
	canary := map[string]string{"tenant-a": "bbcanary-a-" + rh(16), "tenant-b": "bbcanary-b-" + rh(16)}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for tn, v := range canary {
			if r.Header.Get("Authorization") == "Bearer "+v {
				fmt.Fprintf(w, "hello %s", tn)
				return
			}
		}
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer up.Close()
	queries := func(s string) map[string]string {
		return map[string]string{"count_orders": "SELECT count(*) FROM " + s + ".orders"}
	}
	// Two keys (F1 review F-A): the agent key only the issuer process holds
	// (auth/jwt-agent), the operator key for lease-admin/rotator (auth/jwt).
	_, e.agentKey, _ = ed25519.GenerateKey(rand.Reader)
	_, e.opsKey, _ = ed25519.GenerateKey(rand.Reader)
	const issName = "blackbox-supervisor"
	der, _ := x509.MarshalPKIXPublicKey(e.opsKey.Public())
	derA, _ := x509.MarshalPKIXPublicKey(e.agentKey.Public())
	authz := &hookAuthz{real: &Authorizer{Tenants: e.tenants, Online: supervisor.PGEnforcer{Pool: e.enfPool}, PolicyVersion: pv}}
	// In-process issuer with the same key and DB role as the issuer process,
	// for direct adversarial calls; the broker itself uses the process.
	e.issuer = &Issuer{Tenants: e.tenants, Online: supervisor.PGIdentity{Pool: e.idPool}, PolicyVersion: pv,
		AgentKey: e.agentKey, Iss: issName, Aud: "openbao", TTL: sb.MaxJWTTTL}
	proc := e.startIssuerProcess(t, issName, os.Getuid(), 0o600)
	var logs bytes.Buffer
	var logMu sync.Mutex
	cfg := sb.Config{
		BaoAddr: e.addr, AllowInsecureTransport: true, Identity: sb.SocketIdentity{Path: proc.sock, IssuerUID: os.Getuid()}, Authz: authz,
		Log: writerFunc(func(p []byte) (int, error) { logMu.Lock(); defer logMu.Unlock(); return logs.Write(p) }),
		Agents: map[string]sb.Agent{
			"agent-1": {Tenant: "tenant-a", DBs: map[string]bool{"reporting": true}, HTTP: map[string]bool{"billing": true}},
			"agent-2": {Tenant: "tenant-a", DBs: map[string]bool{"reporting": true}},
			"agent-9": {Tenant: "tenant-b", DBs: map[string]bool{"reporting": true}, HTTP: map[string]bool{"billing": true}},
		},
		DBs: map[string]sb.DBTarget{
			"tenant-a/reporting": {DSN: brokDSN, Queries: queries("tenant_a")},
			"tenant-b/reporting": {DSN: brokDSN, Queries: queries("tenant_b")},
		},
		HTTP: map[string]sb.HTTPTarget{
			"tenant-a/billing": {URL: up.URL + "/billing", Secret: "billing-token"},
			"tenant-b/billing": {URL: up.URL + "/billing", Secret: "billing-token"},
		},
	}
	prov := sb.Provision{Addr: e.addr, Token: e.root, IssuerKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		AgentKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: derA})), Issuer: issName, Tenants: tenants, Agents: cfg.Agents, HTTPTargets: cfg.HTTP, DBTTL: "60s", DBMaxTTL: "120s",
		AllowInsecureTransport: true}
	if e.jwtAcc, err = prov.Run(ctx); err != nil {
		t.Fatalf("provision: %v", err)
	}
	for tn, v := range canary {
		e.secrets = append(e.secrets, v)
		// PROVISIONING (root): seed the upstream bearer.
		if c := e.call("POST", e.root, "kv/data/"+tn+"/billing-token", map[string]any{"data": map[string]string{"token": v}}, nil); c >= 300 {
			t.Fatalf("seed kv: %d", c)
		}
	}
	cfg.JWTMountAccessor = e.jwtAcc
	br, err := sb.New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	wDB := func(tn, agent string) sb.Workload {
		return sb.Workload{Role: sb.RoleAgentOp, Tenant: tn, Agent: agent, DB: "reporting"}
	}
	wKV := func(tn, agent string) sb.Workload {
		return sb.Workload{Role: sb.RoleAgentOp, Tenant: tn, Agent: agent, KV: "billing-token"}
	}
	count := sb.Request{Op: sb.OpDBQuery, Target: "reporting", Query: "count_orders"}
	billing := sb.Request{Op: sb.OpHTTPCall, Target: "billing"}
	resA1 := sb.Resource(wDB("tenant-a", "agent-1"), count)
	resA1KV := sb.Resource(wKV("tenant-a", "agent-1"), billing)
	resA2 := sb.Resource(wDB("tenant-a", "agent-2"), count)
	resB9 := sb.Resource(wDB("tenant-b", "agent-9"), count)
	do := func(agent string, r sb.Request, c []byte) (sb.Result, error) {
		r.Cap = c
		return br.Do(ctx, agent, r)
	}
	// login models the compromised broker: whatever JWT it obtained, it logs in.
	login := func(jwt string) (string, error) {
		var err error
		for _, role := range []string{sb.RoleAgentDB, sb.RoleAgentKV} {
			var tok string
			if tok, _, err = sb.LoginJWT(ctx, e.hc, e.addr, role, jwt); err == nil {
				e.secrets = append(e.secrets, tok, jwt)
				return tok, nil
			}
		}
		return "", err
	}

	t.Run("positive_controls", func(t *testing.T) {
		res, err := do("agent-1", count, e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1))
		if err != nil || len(res.Rows) != 1 || res.Rows[0][0] != "3" {
			t.Fatalf("db.query: %+v %v", res, err)
		}
		res, err = do("agent-1", billing, e.capFor(t, uuidA, "agent-1", []string{resA1KV}, time.Minute, 1))
		if err != nil || res.Status != 200 || res.Body != "hello tenant-a" {
			t.Fatalf("http.call: %+v %v", res, err)
		}
		res, err = do("agent-9", count, e.capFor(t, uuidB, "agent-9", []string{resB9}, time.Minute, 1))
		if err != nil || res.Rows[0][0] != "5" {
			t.Fatalf("tenant-b db.query: %+v %v", res, err)
		}
	})

	// F1 regression, ported from secretsbroker (that package cannot import the
	// real issuer). The attacker controls the broker: it holds its Config, so
	// it can call the IdentitySource and OpenBao directly, and it saw agent-1's
	// capability for its own scope.
	t.Run("f1_compromised_broker_cannot_mint_identity_without_capability", func(t *testing.T) {
		seen := e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)
		if err := authz.Verify(ctx, sb.Grant{Cap: seen, Op: sb.OpDBQuery, Resource: resA1}); err != nil {
			t.Fatalf("broker consume: %v", err) // the compromised broker consumes it legitimately
		}
		for name, tc := range map[string]struct {
			w sb.Workload
			g sb.Grant
		}{
			"another agent (agent-2), no capability":           {wDB("tenant-a", "agent-2"), sb.Grant{Op: sb.OpDBQuery, Resource: resA2}},
			"uncovered scope (agent-1 kv), no capability":      {wKV("tenant-a", "agent-1"), sb.Grant{Op: sb.OpHTTPCall, Resource: resA1KV}},
			"another tenant (agent-9), no capability":          {wDB("tenant-b", "agent-9"), sb.Grant{Op: sb.OpDBQuery, Resource: resB9}},
			"confused deputy: agent-1's grant, agent-2 scope":  {wDB("tenant-a", "agent-2"), sb.Grant{Cap: seen, Op: sb.OpDBQuery, Resource: resA1}},
			"confused deputy: agent-1's grant, kv scope":       {wKV("tenant-a", "agent-1"), sb.Grant{Cap: seen, Op: sb.OpDBQuery, Resource: resA1}},
			"substitution: agent-1's cap for agent-2 resource": {wDB("tenant-a", "agent-2"), sb.Grant{Cap: seen, Op: sb.OpDBQuery, Resource: resA2}},
			"substitution: agent-1's cap for tenant-b":         {wDB("tenant-b", "agent-9"), sb.Grant{Cap: seen, Op: sb.OpDBQuery, Resource: resB9}},
			"substitution: agent-1's cap for its kv scope":     {wKV("tenant-a", "agent-1"), sb.Grant{Cap: seen, Op: sb.OpHTTPCall, Resource: resA1KV}},
			"rotator identity":                                 {sb.Workload{Role: sb.RoleRotator}, sb.Grant{}},
		} {
			jwt, err := cfg.Identity.Token(ctx, tc.w, tc.g)
			if err == nil {
				if _, lerr := login(jwt); lerr == nil {
					t.Errorf("F1: %s: compromised broker obtained an OpenBao token", name)
					continue
				}
				t.Errorf("F1: %s: issuer signed a JWT (OpenBao refused it)", name)
				continue
			}
			t.Logf("refused (%s): %v", name, err)
		}
		// The capability it holds still yields exactly its own scope, once.
		jwt, err := cfg.Identity.Token(ctx, wDB("tenant-a", "agent-1"), sb.Grant{Cap: seen, Op: sb.OpDBQuery, Resource: resA1})
		if err != nil {
			t.Fatalf("own scope after refused confused-deputy attempts: %v", err)
		}
		if _, err := cfg.Identity.Token(ctx, wDB("tenant-a", "agent-1"), sb.Grant{Cap: seen, Op: sb.OpDBQuery, Resource: resA1}); err == nil {
			t.Error("second identity for one consumed use")
		}
		tok, err := login(jwt)
		if err != nil {
			t.Fatalf("login with the bound JWT: %v", err)
		}
		defer e.call("POST", tok, "auth/token/revoke-self", nil, nil)
		if c := e.call("GET", tok, "database/creds/tenant-a.agent-1.reporting", nil, nil); c != 200 {
			t.Fatalf("own scope: %d", c)
		}
	})

	// OpenBao itself enforces the scope of a capability-bound JWT: replayed
	// directly to OpenBao within its lifetime, it reaches only that scope.
	t.Run("openbao_confines_bound_jwt_to_capability_scope", func(t *testing.T) {
		c := e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)
		g := sb.Grant{Cap: c, Op: sb.OpDBQuery, Resource: resA1}
		if err := authz.Verify(ctx, g); err != nil {
			t.Fatal(err)
		}
		jwt, err := e.issuer.Token(ctx, wDB("tenant-a", "agent-1"), g)
		if err != nil {
			t.Fatal(err)
		}
		cl := jwtClaims(t, jwt)
		if cl["bb_cap"] != capID(c) || !strings.HasPrefix(cl["jti"].(string), capID(c)+".") || cl["bb_tenant_id"] != uuidA ||
			cl["bb_op"] != sb.OpDBQuery || cl["bb_resource"] != resA1 || cl["agent"] != "agent-1" || cl["db"] != "reporting" || cl["kv"] != nil {
			t.Fatalf("binding claims: %v", cl)
		}
		var toks []string
		for i := 0; i < 2; i++ { // replay of the JWT itself (limit: OpenBao has no jti check)
			tok, err := login(jwt)
			if err != nil {
				t.Fatalf("login %d: %v", i, err)
			}
			toks = append(toks, tok)
		}
		var acc struct {
			Data struct {
				Meta map[string]string `json:"meta"`
			} `json:"data"`
		}
		var self struct {
			Data struct {
				Accessor string `json:"accessor"`
			} `json:"data"`
		}
		// OBSERVATION (root): token metadata names the capability.
		e.call("POST", e.root, "auth/token/lookup", map[string]string{"token": toks[0]}, &self)
		e.call("POST", e.root, "auth/token/lookup-accessor", map[string]string{"accessor": self.Data.Accessor}, &acc)
		if acc.Data.Meta["cap"] != capID(c) || acc.Data.Meta["op"] != sb.OpDBQuery {
			t.Errorf("token metadata does not name the capability: %v", acc.Data.Meta)
		}
		probes := []string{
			"database/creds/tenant-a.agent-2.reporting",
			"database/creds/tenant-b.agent-9.reporting",
			"kv/data/tenant-a/billing-token",
			"kv/data/tenant-b/billing-token",
			"database/config/tenant-a",
		}
		for _, tok := range toks {
			for _, p := range probes {
				if code := e.call("GET", tok, p, nil, nil); code != 403 {
					t.Errorf("OVER-SCOPE not denied by OpenBao: GET %s -> %d", p, code)
				}
			}
			if code := e.call("GET", tok, "database/creds/tenant-a.agent-1.reporting", nil, nil); code != 200 {
				t.Errorf("positive control: %d", code)
			}
			e.call("POST", tok, "auth/token/revoke-self", nil, nil)
		}
		t.Logf("JWT for capability %s: %d over-scope probes x %d logins -> 403; own scope -> 200", capID(c), len(probes), len(toks))
	})

	t.Run("replay_and_skipped_consume", func(t *testing.T) {
		c := e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)
		if _, err := do("agent-1", count, c); err != nil {
			t.Fatal(err)
		}
		if _, err := do("agent-1", count, c); err == nil {
			t.Error("replayed capability accepted by the broker")
		}
		// Issuer side: the one consumed use already has its identity.
		g := sb.Grant{Cap: c, Op: sb.OpDBQuery, Resource: resA1}
		if _, err := e.issuer.Token(ctx, wDB("tenant-a", "agent-1"), g); err == nil || !strings.Contains(err.Error(), "no unminted use consumed by the secrets broker") {
			t.Errorf("replay at the issuer: %v", err)
		}
		// A broker that skips its own consume gets no identity.
		fresh := e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)
		if _, err := e.issuer.Token(ctx, wDB("tenant-a", "agent-1"), sb.Grant{Cap: fresh, Op: sb.OpDBQuery, Resource: resA1}); err == nil ||
			!strings.Contains(err.Error(), "not consumed") {
			t.Errorf("unconsumed capability at the issuer: %v", err)
		}
		// max_uses = 2: exactly two identities, never a third.
		two := e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 2)
		for i := 0; i < 2; i++ {
			if _, err := do("agent-1", count, two); err != nil {
				t.Fatalf("use %d: %v", i+1, err)
			}
		}
		if _, err := e.issuer.Token(ctx, wDB("tenant-a", "agent-1"), sb.Grant{Cap: two, Op: sb.OpDBQuery, Resource: resA1}); err == nil {
			t.Error("third identity for a two-use capability")
		}
	})

	t.Run("concurrent_identity_requests_mint_one", func(t *testing.T) {
		c := e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)
		g := sb.Grant{Cap: c, Op: sb.OpDBQuery, Resource: resA1}
		if err := authz.Verify(ctx, g); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var mu sync.Mutex
		ok := 0
		for i := 0; i < 16; i++ {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if jwt, err := e.issuer.Token(ctx, wDB("tenant-a", "agent-1"), g); err == nil {
					mu.Lock()
					ok++
					e.secrets = append(e.secrets, jwt)
					mu.Unlock()
				}
			}()
		}
		wg.Wait()
		if ok != 1 {
			t.Fatalf("%d identities minted for one consumed use (16 concurrent requests)", ok)
		}
	})

	t.Run("revoked_killed_or_stale_capability", func(t *testing.T) {
		admin := supervisor.PGSupervisor{Pool: e.supPool}
		c := e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)
		if err := admin.RevokeCapability(ctx, uuidA, capID(c)); err != nil {
			t.Fatal(err)
		}
		if _, err := do("agent-1", count, c); err == nil {
			t.Error("revoked capability accepted")
		}
		// Stale: issued under an older policy version.
		old := *e.sup
		old.PolicyVersion = pv - 1
		tok, _, err := old.Issue(ctx, supervisor.Spec{Tenant: uuidA, Subject: "agent-1", Operation: Operation, Scope: []string{resA1}, TTL: time.Minute, MaxUses: 1}, "")
		if err != nil {
			t.Fatal(err)
		}
		if _, err := do("agent-1", count, []byte(tok)); err == nil {
			t.Error("capability of an old policy version accepted")
		}
		// Concurrent revocation: revoked after the broker consumed it, before
		// the issuer signs (the operation is in flight).
		c = e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)
		authz.mu.Lock()
		authz.after = func() {
			if err := admin.RevokeCapability(ctx, uuidA, capID(c)); err != nil {
				t.Error(err)
			}
		}
		authz.mu.Unlock()
		if _, err := do("agent-1", count, c); err == nil {
			t.Error("capability revoked mid-flight still produced a result")
		}
		// Kill switch on the agent mid-flight; then unkill for later tests.
		c = e.capFor(t, uuidA, "agent-2", []string{resA2}, time.Minute, 1)
		authz.mu.Lock()
		authz.after = func() {
			if err := admin.Kill(ctx, uuidA, "agent-2"); err != nil {
				t.Error(err)
			}
		}
		authz.mu.Unlock()
		if _, err := do("agent-2", count, c); err == nil {
			t.Error("agent killed mid-flight still produced a result")
		}
		if err := e.admin.Unkill(ctx, uuidA, "agent-2"); err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(logs.String(), `"reason":"backend refused"`) {
			t.Error("mid-flight refusals were not logged by the broker")
		}
	})

	t.Run("cross_tenant_scope_expansion_expiry_and_issuer_mismatch", func(t *testing.T) {
		g := func(c []byte, op, res string) sb.Grant { return sb.Grant{Cap: c, Op: op, Resource: res} }
		h := strings.Repeat("0", 64)
		cases := map[string]struct {
			w sb.Workload
			g sb.Grant
		}{
			// Capability of tenant A used for a tenant-b resource.
			"cross-tenant resource": {wDB("tenant-b", "agent-9"), g(e.capFor(t, uuidA, "agent-9", []string{"tenant-b/"}, time.Minute, 1), sb.OpDBQuery, resB9)},
			// Tenant B's capability naming a tenant-a resource (wrong issuer key for tenant-a).
			"tenant-b cap for tenant-a": {wDB("tenant-a", "agent-1"), g(e.capFor(t, uuidB, "agent-1", []string{resA1}, time.Minute, 1), sb.OpDBQuery, resA1)},
			// Prefix tricks: a scope without the trailing "/" is exact; a
			// prefix stops at a segment boundary; dot segments are refused.
			"exact scope is not a prefix": {wDB("tenant-a", "agent-1"), g(e.capFor(t, uuidA, "agent-1", []string{"tenant-a/agent-1/db/reporting"}, time.Minute, 1), sb.OpDBQuery, resA1)},
			"db prefix does not cover kv": {wKV("tenant-a", "agent-1"), g(e.capFor(t, uuidA, "agent-1", []string{"tenant-a/agent-1/db/"}, time.Minute, 1), sb.OpHTTPCall, resA1KV)},
			"agent-1 prefix vs agent-10":  {wDB("tenant-a", "agent-10"), g(e.capFor(t, uuidA, "agent-10", []string{"tenant-a/agent-1"}, time.Minute, 1), sb.OpDBQuery, sb.Resource(wDB("tenant-a", "agent-10"), count))},
			"dot segment":                 {wDB("tenant-a", "agent-1"), g(e.capFor(t, uuidA, "agent-1", []string{"tenant-a/agent-1/"}, time.Minute, 1), sb.OpDBQuery, "tenant-a/agent-1/db/../db/reporting/count_orders#"+h)},
			"extra segment":               {wDB("tenant-a", "agent-1"), g(e.capFor(t, uuidA, "agent-1", []string{"tenant-a/agent-1/"}, time.Minute, 1), sb.OpDBQuery, "tenant-a/agent-1/db/reporting/x/count_orders#"+h)},
			"op/resource kind mismatch":   {wDB("tenant-a", "agent-1"), g(e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1), sb.OpHTTPCall, resA1)},
			// Subject is the agent named in the resource; a cap for agent-2 cannot be used for agent-1.
			"cap subject differs": {wDB("tenant-a", "agent-1"), g(e.capFor(t, uuidA, "agent-2", []string{"tenant-a/"}, time.Minute, 1), sb.OpDBQuery, resA1)},
			// Capability signed by an unknown supervisor key.
			"foreign supervisor key": {wDB("tenant-a", "agent-1"), g(func() []byte {
				_, k, _ := ed25519.GenerateKey(rand.Reader)
				s := *e.sup
				s.Keys = map[string]ed25519.PrivateKey{uuidA: k}
				tok, _, _ := s.Issue(ctx, supervisor.Spec{Tenant: uuidA, Subject: "agent-1", Operation: Operation, Scope: []string{resA1}, TTL: time.Minute, MaxUses: 1}, "")
				return []byte(tok)
			}(), sb.OpDBQuery, resA1)},
			// Another operation in the Supervisor vocabulary.
			"capability for fs.read": {wDB("tenant-a", "agent-1"), g(func() []byte {
				tok, _, err := e.sup.Issue(ctx, supervisor.Spec{Tenant: uuidA, Subject: "agent-1", Operation: "fs.read", Scope: []string{resA1}, TTL: time.Minute, MaxUses: 1}, "")
				if err != nil {
					t.Fatal(err)
				}
				return []byte(tok)
			}(), sb.OpDBQuery, resA1)},
		}
		for name, tc := range cases {
			// Even if the broker consumed it (it may not), the issuer refuses.
			_ = authz.real.Verify(ctx, tc.g)
			if jwt, err := e.issuer.Token(ctx, tc.w, tc.g); err == nil {
				e.secrets = append(e.secrets, jwt)
				t.Errorf("%s: issuer signed", name)
			} else {
				t.Logf("refused (%s): %v", name, err)
			}
		}
		// Expired: a short capability consumed in time, identity requested
		// after its expiry (the TTL leaves room for a slow registration).
		c := e.capFor(t, uuidA, "agent-1", []string{resA1}, 8*time.Second, 1)
		ge := sb.Grant{Cap: c, Op: sb.OpDBQuery, Resource: resA1}
		if err := authz.Verify(ctx, ge); err != nil {
			t.Fatal(err)
		}
		_, capExp := capField(c)
		time.Sleep(time.Until(time.Unix(capExp, 0)) + 500*time.Millisecond)
		if _, err := e.issuer.Token(ctx, wDB("tenant-a", "agent-1"), ge); err == nil {
			t.Error("expired capability: issuer signed")
		} else {
			t.Logf("refused (expired): %v", err)
		}
		// JWT exp never exceeds the capability's expiry (capability 20 s < JWT TTL 60 s).
		c = e.capFor(t, uuidA, "agent-1", []string{resA1}, 20*time.Second, 1)
		ge = sb.Grant{Cap: c, Op: sb.OpDBQuery, Resource: resA1}
		if err := authz.Verify(ctx, ge); err != nil {
			t.Fatal(err)
		}
		jwt, err := e.issuer.Token(ctx, wDB("tenant-a", "agent-1"), ge)
		if err != nil {
			t.Fatal(err)
		}
		e.secrets = append(e.secrets, jwt)
		_, capExp = capField(c)
		if exp := int64(jwtClaims(t, jwt)["exp"].(float64)); exp > capExp {
			t.Errorf("JWT exp %d outlives the capability (%d)", exp, capExp)
		}
		// Audience / issuer mismatch: OpenBao refuses a correctly bound JWT
		// signed with the right key but the wrong aud or iss.
		for name, ia := range map[string][2]string{"wrong audience": {issName, "other"}, "wrong issuer": {"evil", "openbao"}} {
			iss := &Issuer{Tenants: e.tenants, Online: supervisor.PGIdentity{Pool: e.idPool}, PolicyVersion: pv,
				AgentKey: e.agentKey, Iss: ia[0], Aud: ia[1], TTL: sb.MaxJWTTTL}
			c := e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)
			g := sb.Grant{Cap: c, Op: sb.OpDBQuery, Resource: resA1}
			if err := authz.Verify(ctx, g); err != nil {
				t.Fatal(err)
			}
			jwt, err := iss.Token(ctx, wDB("tenant-a", "agent-1"), g)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := login(jwt); err == nil {
				t.Errorf("%s: OpenBao accepted the JWT", name)
			}
		}
	})

	t.Run("broker_end_to_end_denials", func(t *testing.T) {
		for name, tc := range map[string]struct {
			agent string
			r     sb.Request
			c     []byte
		}{
			"no capability":                   {"agent-1", count, nil},
			"agent-1's capability on agent-2": {"agent-2", count, e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)},
			"agent-1 db capability for http":  {"agent-1", billing, e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)},
			"tenant-a capability on agent-9":  {"agent-9", count, e.capFor(t, uuidA, "agent-9", []string{resB9}, time.Minute, 1)},
		} {
			if res, err := do(tc.agent, tc.r, tc.c); err == nil {
				t.Errorf("%s: allowed %+v", name, res)
			}
		}
	})

	// F1 review F-A: whoever holds the operator key (the rotator, Terminate's
	// lease-admin signer) cannot produce an agent-op JWT OpenBao accepts.
	t.Run("operator_key_cannot_sign_agent_op", func(t *testing.T) {
		ops := &sb.JWTIssuer{Key: e.opsKey, Issuer: issName, Audience: "openbao", TTL: sb.MaxJWTTTL}
		w := wDB("tenant-a", "agent-2")
		if _, err := ops.Token(ctx, w, sb.Grant{Op: sb.OpDBQuery, Resource: resA2}); err == nil {
			t.Error("operator JWTIssuer signed an agent-op identity")
		}
		// Hand-built, correctly shaped agent-op claims signed with the operator key.
		claims, err := sb.AgentClaims(w, "00000000-0000-4000-8000-000000000001", uuidA, sb.OpDBQuery, resA2, issName, "openbao",
			sb.MaxJWTTTL, time.Now(), time.Now().Add(time.Minute))
		if err != nil {
			t.Fatal(err)
		}
		forged, _ := sb.SignJWT(e.opsKey, claims)
		if _, err := login(forged); err == nil {
			t.Error("F-A: OpenBao accepted an agent-op JWT signed with the operator (rotator) key")
		}
		// Positive control: the same claims signed with the agent key log in.
		good, _ := sb.SignJWT(e.agentKey, claims)
		tok, err := login(good)
		if err != nil {
			t.Fatalf("positive control: %v", err)
		}
		e.call("POST", tok, "auth/token/revoke-self", nil, nil)
		// The agent key cannot act as lease-admin on the operator mount.
		now := time.Now().Unix()
		la, _ := sb.SignJWT(e.agentKey, map[string]any{"iss": issName, "sub": "ops/lease-admin", "aud": "openbao",
			"iat": now, "nbf": now, "exp": now + 60, "bb_role": sb.RoleLeaseAdmin})
		if _, _, err := sb.LoginJWT(ctx, e.hc, e.addr, sb.RoleLeaseAdmin, la); err == nil {
			t.Error("F-A: OpenBao accepted a lease-admin JWT signed with the agent key")
		}
	})

	// F1 review F-C: with a prefix capability the issuer mints only for the
	// exact resource the broker consumed.
	t.Run("prefix_capability_binds_the_consumed_resource", func(t *testing.T) {
		resX := sb.Resource(wDB("tenant-a", "agent-1"), sb.Request{Query: "count_orders", Args: []string{"1"}})
		c := e.capFor(t, uuidA, "agent-1", []string{"tenant-a/agent-1/db/reporting/"}, time.Minute, 1)
		if err := authz.Verify(ctx, sb.Grant{Cap: c, Op: sb.OpDBQuery, Resource: resA1}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.issuer.Token(ctx, wDB("tenant-a", "agent-1"), sb.Grant{Cap: c, Op: sb.OpDBQuery, Resource: resX}); err == nil {
			t.Error("F-C: identity minted for a resource the broker did not consume")
		} else {
			t.Logf("refused (other resource under the prefix): %v", err)
		}
		if _, err := e.issuer.Token(ctx, wDB("tenant-a", "agent-1"), sb.Grant{Cap: c, Op: sb.OpDBQuery, Resource: resA1}); err != nil {
			t.Fatalf("consumed resource: %v", err)
		}
	})

	// F1 review F-G: a use consumed by an ordinary enforcement point of the
	// tenant (not the broker) does not satisfy the issuer.
	t.Run("only_the_broker_enforcer_enables_a_mint", func(t *testing.T) {
		c := e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)
		other := &Authorizer{Tenants: e.tenants, Online: supervisor.PGEnforcer{Pool: e.enfxPool}, PolicyVersion: pv}
		if err := other.Verify(ctx, sb.Grant{Cap: c, Op: sb.OpDBQuery, Resource: resA1}); err != nil {
			t.Fatal(err)
		}
		if _, err := e.issuer.Token(ctx, wDB("tenant-a", "agent-1"), sb.Grant{Cap: c, Op: sb.OpDBQuery, Resource: resA1}); err == nil {
			t.Error("F-G: identity minted for a use consumed by a non-broker enforcer")
		} else {
			t.Logf("refused (consumed by a non-broker enforcer): %v", err)
		}
	})

	// F1 review F-D: the issuer is its own process; the broker reaches it only
	// over the peer-checked socket and holds no key.
	t.Run("issuer_process_boundary", func(t *testing.T) {
		if _, err := do("agent-1", count, e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)); err != nil {
			t.Fatalf("broker -> bbidissuer process: %v", err)
		}
		wrong := e.startIssuerProcess(t, issName, os.Getuid()+1, 0o600)
		g := sb.Grant{Cap: e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1), Op: sb.OpDBQuery, Resource: resA1}
		if err := authz.Verify(ctx, g); err != nil {
			t.Fatal(err)
		}
		if _, err := (sb.SocketIdentity{Path: wrong.sock, IssuerUID: os.Getuid(), Timeout: 3 * time.Second}).Token(ctx, wDB("tenant-a", "agent-1"), g); err == nil {
			t.Error("issuer process served a peer that is not the configured broker uid")
		}
		if out, err := e.runIssuerExpectExit(t, issName, 0o644); err == nil {
			t.Errorf("issuer process started with a world-readable key: %s", out)
		} else {
			t.Logf("refused world-readable key: %s", strings.TrimSpace(out))
		}
	})

	t.Run("role_separation", func(t *testing.T) {
		probe := e.capFor(t, uuidA, "agent-1", []string{resA1}, time.Minute, 1)
		if _, err := e.idPool.Exec(ctx, `SELECT sup.consume($1,$2,'agent-1','secret.use',NULL,$3,'x')`, capID(probe), uuidA, make([]byte, 32)); err == nil {
			t.Error("identity (issuer) role can consume capabilities")
		}
		if _, err := e.enfPool.Exec(ctx, `SELECT sup.mint_identity($1,$2,'agent-1','secret.use',NULL,$3,'x')`, capID(probe), uuidA, make([]byte, 32)); err == nil {
			t.Error("enforcer (broker) role can mint identities")
		}
		if _, err := e.enfPool.Exec(ctx, `SELECT sup.bind_enforcer_kind($1,$2,'identity')`, e.enfRole, uuidA); err == nil {
			t.Error("broker role can change binding kinds")
		}
		if _, err := e.idPool.Exec(ctx, `SELECT count(*) FROM sup.audit`); err == nil {
			t.Error("identity role can read the audit table")
		}
	})

	t.Run("no_secret_in_logs", func(t *testing.T) {
		logMu.Lock()
		defer logMu.Unlock()
		for _, s := range e.secrets {
			if s != "" && strings.Contains(logs.String(), s) {
				t.Errorf("secret (len %d) in broker logs", len(s))
			}
		}
	})
}

type issuerProc struct{ sock string }

// issuerFiles writes the issuer process's key files (agent key with keyMode)
// and tenants file into a fresh short directory (Unix socket path limit).
func (e *f1Env) issuerFiles(t *testing.T, keyMode os.FileMode) (string, []string) {
	t.Helper()
	dir, err := os.MkdirTemp("/tmp", "bbid")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	writeKey := func(name string, k ed25519.PrivateKey, mode os.FileMode) string {
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	ts := map[string]map[string]string{}
	for name, tn := range e.tenants {
		der, _ := x509.MarshalPKIXPublicKey(tn.IssuerKey)
		ts[name] = map[string]string{"id": tn.ID, "issuer_key_pem": string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	}
	tj, _ := json.Marshal(ts)
	if err := os.WriteFile(filepath.Join(dir, "tenants.json"), tj, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir, []string{
		"BLACKBOX_IDISSUER_AGENT_KEY_FILE=" + writeKey("agent.pem", e.agentKey, keyMode),
		"BLACKBOX_IDISSUER_OPS_KEY_FILE=" + writeKey("ops.pem", e.opsKey, 0o600),
		"BLACKBOX_IDISSUER_PG_DSN=" + e.idDSN,
		"BLACKBOX_IDISSUER_TENANTS_FILE=" + filepath.Join(dir, "tenants.json"),
		"BLACKBOX_IDISSUER_POLICY_VERSION=" + strconv.Itoa(pv),
	}
}

var (
	buildIssuer sync.Once
	issuerBin   string
	issuerErr   error
)

func issuerBinary(t *testing.T) string {
	t.Helper()
	buildIssuer.Do(func() {
		dir, err := os.MkdirTemp("", "bbidissuer-bin")
		if err != nil {
			issuerErr = err
			return
		}
		issuerBin = filepath.Join(dir, "bbidissuer")
		if out, err := exec.Command("go", "build", "-o", issuerBin, "github.com/EyalWorkNow/blackbox/services/control/cmd/bbidissuer").CombinedOutput(); err != nil {
			issuerErr = fmt.Errorf("build bbidissuer: %v: %s", err, out)
		}
	})
	if issuerErr != nil {
		t.Fatal(issuerErr)
	}
	return issuerBin
}

func (e *f1Env) issuerCmd(t *testing.T, iss string, brokerUID int, keyMode os.FileMode) (*exec.Cmd, string) {
	dir, envs := e.issuerFiles(t, keyMode)
	sock := filepath.Join(dir, "s")
	cmd := exec.Command(issuerBinary(t))
	cmd.Env = append(envs, "BLACKBOX_IDISSUER_SOCKET="+sock, "BLACKBOX_IDISSUER_BROKER_UID="+strconv.Itoa(brokerUID),
		"BLACKBOX_IDISSUER_ISSUER="+iss, "BLACKBOX_IDISSUER_ALLOW_SAME_UID=dev-only", "BLACKBOX_ENV=test")
	return cmd, sock
}

// startIssuerProcess runs cmd/bbidissuer as a separate process that serves
// only brokerUID on a fresh socket, and waits until it listens.
func (e *f1Env) startIssuerProcess(t *testing.T, iss string, brokerUID int, keyMode os.FileMode) issuerProc {
	t.Helper()
	cmd, sock := e.issuerCmd(t, iss, brokerUID, keyMode)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = cmd.Process.Signal(os.Interrupt); _ = cmd.Wait() })
	for i := 0; i < 300; i++ {
		if _, err := os.Stat(sock); err == nil {
			return issuerProc{sock: sock}
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatalf("bbidissuer did not start: %s", stderr.String())
	return issuerProc{}
}

// runIssuerExpectExit runs the issuer process and returns its output and exit error.
func (e *f1Env) runIssuerExpectExit(t *testing.T, iss string, keyMode os.FileMode) (string, error) {
	cmd, _ := e.issuerCmd(t, iss, os.Getuid(), keyMode)
	done := make(chan error, 1)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		return "", err
	}
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return out.String(), err
	case <-time.After(30 * time.Second):
		_ = cmd.Process.Kill()
		return out.String(), nil // still running: it accepted the key
	}
}
