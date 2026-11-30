//go:build vault

// Integration test against real OpenBao 2.7.3 + PostgreSQL 18.7
// (make secrets-broker-it). Env (generated per run by the make target, never
// committed): BLACKBOX_TEST_BAO_ADDR, BLACKBOX_TEST_BAO_ROOT_TOKEN,
// BLACKBOX_TEST_PG_OWNER_DSN (host side), BLACKBOX_TEST_PG_NET_ADDR (host:port
// as OpenBao reaches PostgreSQL on the docker network).
//
// The root token is used ONLY by bootstrap() (provisioning) and by two
// clearly marked observation/misconfiguration steps. The broker never gets it.
package secretsbroker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
)

type itEnv struct {
	t        *testing.T
	addr     string
	root     string // provisioning only
	ownerDSN string
	brokDSN  string // DSN without credentials, as the broker reaches PG
	netAddr  string
	hc       *http.Client
	issuer   testIssuer
	jwtAcc   string
	prov     Provision
	rootPW   map[string]string // initial OpenBao DB root passwords per tenant
	secrets  []string          // every secret value; must never appear in logs/responses
}

func randHex(n int) string { b := make([]byte, n); _, _ = rand.Read(b); return hex.EncodeToString(b) }

func (e *itEnv) call(method, tok, path string, in, out any) int {
	e.t.Helper()
	code, err := Call(context.Background(), e.hc, e.addr, method, tok, path, in, out)
	if err != nil {
		e.t.Fatalf("%s %s: %v", method, path, err)
	}
	return code
}

func (e *itEnv) ok(method, tok, path string, in, out any) {
	e.t.Helper()
	if c := e.call(method, tok, path, in, out); c >= 300 {
		e.t.Fatalf("%s %s: HTTP %d", method, path, c)
	}
}

func (e *itEnv) owner(sql string, args ...any) {
	e.t.Helper()
	c, err := pgx.Connect(context.Background(), e.ownerDSN)
	if err != nil {
		e.t.Fatal(err)
	}
	defer c.Close(context.Background())
	if _, err := c.Exec(context.Background(), sql, args...); err != nil {
		e.t.Fatalf("owner SQL %q: %v", sql, err)
	}
}

func (e *itEnv) roleExists(name string) bool {
	e.t.Helper()
	c, err := pgx.Connect(context.Background(), e.ownerDSN)
	if err != nil {
		e.t.Fatal(err)
	}
	defer c.Close(context.Background())
	var n int
	if err := c.QueryRow(context.Background(), "SELECT count(*) FROM pg_roles WHERE rolname=$1", name).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n == 1
}

func (e *itEnv) pgAs(user, pass string) (*pgx.Conn, error) {
	pc, err := pgx.ParseConfig(e.brokDSN)
	if err != nil {
		return nil, err
	}
	pc.User, pc.Password = user, pass
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	return pgx.ConnectConfig(ctx, pc)
}

func sqlState(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func eventually(d time.Duration, f func() bool) bool {
	for end := time.Now().Add(d); time.Now().Before(end); time.Sleep(100 * time.Millisecond) {
		if f() {
			return true
		}
	}
	return f()
}

// leak logs in exactly as the broker would and hands the vault token to the
// test: it models a broker memory disclosure or a stolen token.
func (e *itEnv) leak(role string, w Workload) (tok, acc string) {
	e.t.Helper()
	jwt, err := e.mint(w)
	if err != nil {
		e.t.Fatal(err)
	}
	if role == RoleAgentOp {
		role = LoginRole(w)
	}
	mount := OpsJWTMount
	if strings.HasPrefix(role, "agent-") {
		mount = AgentJWTMount
	}
	var out struct {
		Auth struct {
			ClientToken string `json:"client_token"`
			Accessor    string `json:"accessor"`
		} `json:"auth"`
	}
	if code := e.call("POST", "", "auth/"+mount+"/login", map[string]string{"role": role, "jwt": jwt}, &out); code != 200 {
		err = fmt.Errorf("login HTTP %d", code)
	}
	tok, acc = out.Auth.ClientToken, out.Auth.Accessor
	if err != nil {
		e.t.Fatalf("login %s %+v: %v", role, w, err)
	}
	e.secrets = append(e.secrets, tok, jwt)
	return tok, acc
}

// mint signs a JWT for w as the test issuer does (agent-op bound to a made-up
// capability id for w's own scope; see testIssuer).
func (e *itEnv) mint(w Workload) (string, error) {
	if w.Role != RoleAgentOp {
		return e.issuer.Token(context.Background(), w, Grant{})
	}
	r := Request{Op: OpDBQuery, Query: "leak"}
	if w.KV != "" {
		r = Request{Op: OpHTTPCall, Target: "leak"}
	}
	return e.issuer.Token(context.Background(), w, Grant{Op: r.Op, Resource: Resource(w, r)})
}

type dbCreds struct {
	LeaseID       string `json:"lease_id"`
	LeaseDuration int    `json:"lease_duration"`
	Data          struct {
		Username string `json:"username"`
		Password string `json:"password"`
	} `json:"data"`
}

func (e *itEnv) creds(tok, role string) (dbCreds, int) {
	var c dbCreds
	code := e.call("GET", tok, "database/creds/"+role, nil, &c)
	if c.Data.Password != "" {
		e.secrets = append(e.secrets, c.Data.Password)
	}
	return c, code
}

// newEnv reads the env, creates test tables and the issuer key. OpenBao is
// configured afterwards by provision(), which runs the SHIPPED Provision code.
func newEnv(t *testing.T) *itEnv {
	e := &itEnv{t: t, addr: os.Getenv("BLACKBOX_TEST_BAO_ADDR"), root: os.Getenv("BLACKBOX_TEST_BAO_ROOT_TOKEN"),
		ownerDSN: os.Getenv("BLACKBOX_TEST_PG_OWNER_DSN"), netAddr: os.Getenv("BLACKBOX_TEST_PG_NET_ADDR"),
		hc: &http.Client{Timeout: 15 * time.Second}, rootPW: map[string]string{}}
	if e.addr == "" || e.root == "" || e.ownerDSN == "" || e.netAddr == "" {
		t.Fatal("BLACKBOX_TEST_BAO_ADDR / _ROOT_TOKEN / BLACKBOX_TEST_PG_OWNER_DSN / _PG_NET_ADDR not set; run `make secrets-broker-it`")
	}
	e.secrets = append(e.secrets, e.root)
	oc, err := pgx.ParseConfig(e.ownerDSN)
	if err != nil {
		t.Fatal(err)
	}
	e.brokDSN = fmt.Sprintf("postgres://%s:%d/%s?sslmode=disable", oc.Host, oc.Port, oc.Database)
	var health struct{ Version string }
	e.ok("GET", "", "sys/health", nil, &health)
	if health.Version != "2.7.3" {
		t.Fatalf("expected pinned OpenBao 2.7.3, got %s", health.Version)
	}
	t.Logf("OpenBao %s", health.Version)
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	_, agentKey, _ := ed25519.GenerateKey(rand.Reader)
	e.issuer = testIssuer{&JWTIssuer{Key: priv, Issuer: "blackbox-supervisor", Audience: "openbao", TTL: 60 * time.Second}, agentKey}
	return e
}

// provision: test data tables, then the SHIPPED tenant SQL and Provision.Run
// with the PROVISIONING (root) token. The broker never receives that token.
func (e *itEnv) provision(cfg Config) {
	t := e.t
	var tenants []ProvisionTenant
	for i, tn := range []string{"tenant-a", "tenant-b"} {
		s := TenantSchema(tn)
		pw := randHex(16)
		e.rootPW[tn] = pw
		e.secrets = append(e.secrets, pw)
		e.owner(fmt.Sprintf(`CREATE SCHEMA %[1]s; CREATE TABLE %[1]s.orders(id int, amount int);
			INSERT INTO %[1]s.orders SELECT g, g*10 FROM generate_series(1, %[2]d) g;`, s, 3+2*i))
		sql, err := TenantDBSQL(s, pw)
		if err != nil {
			t.Fatal(err)
		}
		e.owner(sql)
		tenants = append(tenants, ProvisionTenant{Tenant: tn, RootUser: "bao_root_" + s, RootPassword: pw,
			ConnectionURL: "postgresql://{{username}}:{{password}}@" + e.netAddr + "/blackbox?sslmode=disable"})
	}
	der, _ := x509.MarshalPKIXPublicKey(e.issuer.Key.Public())
	derA, _ := x509.MarshalPKIXPublicKey(e.issuer.agent.Public())
	e.prov = Provision{Addr: e.addr, Token: e.root, IssuerKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})),
		AgentKeyPEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: derA})),
		Issuer:      e.issuer.Issuer, Tenants: tenants, Agents: cfg.Agents, HTTPTargets: cfg.HTTP, DBTTL: "60s", DBMaxTTL: "120s",
		AllowInsecureTransport: true}
	acc, err := e.prov.Run(context.Background())
	if err != nil {
		t.Fatalf("provision: %v", err)
	}
	// Idempotent: a second run (e.g. after a registry change) succeeds and
	// changes nothing that matters.
	acc2, err := e.prov.Run(context.Background())
	if err != nil || acc2 != acc {
		t.Fatalf("provision re-run: acc %q vs %q, err %v", acc2, acc, err)
	}
	t.Logf("provision ran twice: ok (registry includes two HTTP targets sharing one secret)")
	e.jwtAcc = acc
}

type upstream struct {
	srv     *httptest.Server
	mu      sync.Mutex
	valid   map[string]string // bearer -> tenant
	release chan struct{}     // /slow blocks until closed
	once    sync.Once
	inSlow  atomic.Int32
}

func (u *upstream) unblock() { u.once.Do(func() { close(u.release) }) }

func newUpstream() *upstream {
	u := &upstream{valid: map[string]string{}, release: make(chan struct{})}
	u.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			u.inSlow.Add(1)
			<-u.release
		}
		h := r.Header.Get("Authorization")
		u.mu.Lock()
		tn, ok := u.valid[strings.TrimPrefix(h, "Bearer ")]
		u.mu.Unlock()
		if !ok {
			w.WriteHeader(http.StatusUnauthorized)
			fmt.Fprintf(w, "rejected credential %q", h) // reflects the credential on purpose
			return
		}
		fmt.Fprintf(w, "hello %s; you sent %q", tn, h) // reflects the credential on purpose
	}))
	return u
}

func (u *upstream) set(tok, tenant string) { u.mu.Lock(); u.valid[tok] = tenant; u.mu.Unlock() }
func (u *upstream) drop(tok string)        { u.mu.Lock(); delete(u.valid, tok); u.mu.Unlock() }

func TestOpenBaoSecretsBroker(t *testing.T) {
	e := newEnv(t)
	up := newUpstream()
	defer up.srv.Close()
	defer up.unblock() // runs first: never leave /slow blocked on failure
	canary := map[string]string{"tenant-a": "bbcanary-a-" + randHex(16), "tenant-b": "bbcanary-b-" + randHex(16)}

	queries := func(s string) map[string]string {
		return map[string]string{
			"count_orders": "SELECT count(*) FROM " + s + ".orders",
			"orders_over":  "SELECT count(*) FROM " + s + ".orders WHERE amount > $1::int",
			"whoami":       "SELECT current_user::text",
		}
	}
	authz := newGrants()
	var logs bytes.Buffer
	var logMu sync.Mutex
	cfg := Config{
		BaoAddr: e.addr, AllowInsecureTransport: true, Identity: e.issuer, Authz: authz,
		Log: writerFunc(func(p []byte) (int, error) { logMu.Lock(); defer logMu.Unlock(); return logs.Write(p) }),
		Agents: map[string]Agent{
			"agent-1": {Tenant: "tenant-a", DBs: map[string]bool{"reporting": true}, HTTP: map[string]bool{"billing": true}},
			"agent-2": {Tenant: "tenant-a", DBs: map[string]bool{"reporting": true}},
			"agent-k": {Tenant: "tenant-a", DBs: map[string]bool{"reporting": true}, HTTP: map[string]bool{"slow": true, "billing": true}}, // two targets, one secret
			"agent-9": {Tenant: "tenant-b", DBs: map[string]bool{"reporting": true}, HTTP: map[string]bool{"billing": true}},
			"agent-z": {Tenant: "tenant-a", DBs: map[string]bool{"reporting": true}}, // never runs an op before Terminate
		},
		DBs: map[string]DBTarget{
			"tenant-a/reporting": {DSN: e.brokDSN, Queries: queries("tenant_a")},
			"tenant-b/reporting": {DSN: e.brokDSN, Queries: queries("tenant_b")},
		},
		HTTP: map[string]HTTPTarget{
			"tenant-a/billing": {URL: up.srv.URL + "/billing", Secret: "billing-token"},
			"tenant-a/slow":    {URL: up.srv.URL + "/slow", Secret: "billing-token"},
			"tenant-b/billing": {URL: up.srv.URL + "/billing", Secret: "billing-token"},
		},
	}
	e.provision(cfg)
	for tn, v := range canary {
		e.secrets = append(e.secrets, v)
		// PROVISIONING (root): seed the upstream bearer.
		e.ok("POST", e.root, "kv/data/"+tn+"/billing-token", map[string]any{"data": map[string]string{"token": v}}, nil)
		up.set(v, tn)
	}
	cfg.JWTMountAccessor = e.jwtAcc
	br, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	var responses bytes.Buffer
	var respMu sync.Mutex
	srv := map[string]*httptest.Server{}
	for a := range cfg.Agents {
		srv[a] = httptest.NewServer(br.Handler(a))
		defer srv[a].Close()
	}
	// do sends a request over the agent's channel with a fresh capability for
	// exactly that request, and records the raw wire response.
	doCap := func(agent string, r Request, capability []byte) (int, Result, string) {
		r.Cap = capability
		bs, _ := json.Marshal(r)
		resp, err := http.Post(srv[agent].URL, "application/json", bytes.NewReader(bs))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		raw, _ := io.ReadAll(resp.Body)
		respMu.Lock()
		responses.Write(raw)
		respMu.Unlock()
		var res Result
		var er struct{ Error string }
		_ = json.Unmarshal(raw, &res)
		_ = json.Unmarshal(raw, &er)
		return resp.StatusCode, res, er.Error
	}
	do := func(agent string, r Request) (int, Result, string) {
		return doCap(agent, r, authz.Grant(r.Op, resOf(cfg.Agents[agent].Tenant, agent, r)))
	}
	whoami := Request{Op: OpDBQuery, Target: "reporting", Query: "whoami"}

	t.Run("provision_refuses_tampered_preexisting_state", func(t *testing.T) {
		ctx := context.Background()
		ent1 := EntityName(Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "reporting"})
		// Each case: TAMPER (root) -> Provision must fail naming it -> revert.
		for _, tc := range []struct {
			name, want     string
			tamper, revert func()
		}{
			{"preset token_period on the agent-db JWT role", "auth/jwt-agent/role/agent-db differs",
				func() {
					e.ok("POST", e.root, "auth/jwt-agent/role/agent-db", with(JWTRole(RoleAgentDB), "token_period", "1h"), nil)
				},
				func() { e.ok("DELETE", e.root, "auth/jwt-agent/role/agent-db", nil, nil) }},
			{"operator role on the agent mount", `unexpected JWT role "lease-admin"`,
				func() { e.ok("POST", e.root, "auth/jwt-agent/role/lease-admin", JWTRole(RoleLeaseAdmin), nil) },
				func() { e.ok("DELETE", e.root, "auth/jwt-agent/role/lease-admin", nil, nil) }},
			{"groups_claim preset on lease-admin", "auth/jwt/role/lease-admin differs",
				func() {
					e.ok("POST", e.root, "auth/jwt/role/lease-admin", with(JWTRole(RoleLeaseAdmin), "groups_claim", "groups"), nil)
				},
				func() { e.ok("DELETE", e.root, "auth/jwt/role/lease-admin", nil, nil) }},
			{"renew statements preset on a DB role", "database/roles/tenant-a.agent-1.reporting differs",
				func() {
					e.ok("POST", e.root, "database/roles/tenant-a.agent-1.reporting", with(DBRole("tenant-a", "60s", "120s"), "renew_statements", []string{`ALTER ROLE "{{name}}" SUPERUSER;`}), nil)
				},
				func() { e.ok("DELETE", e.root, "database/roles/tenant-a.agent-1.reporting", nil, nil) }},
			{"extra policy on an agent entity", "carries policies",
				func() {
					e.ok("POST", e.root, "identity/entity/name/"+ent1, map[string]any{"policies": []string{"rotator"}}, nil)
				},
				func() {
					e.ok("POST", e.root, "identity/entity/name/"+ent1, map[string]any{"policies": []string{}}, nil)
				}},
			{"agent entity in a group", "carries policies",
				func() {
					var ent struct{ Data struct{ ID string } }
					e.ok("GET", e.root, "identity/entity/name/"+ent1, nil, &ent)
					e.ok("POST", e.root, "identity/group", map[string]any{"name": "evil", "policies": []string{"rotator"}, "member_entity_ids": []string{ent.Data.ID}}, nil)
				},
				func() { e.ok("DELETE", e.root, "identity/group/name/evil", nil, nil) }},
			{"disabled entity still in the registry", "is disabled",
				func() { e.ok("POST", e.root, "identity/entity/name/"+ent1, map[string]any{"disabled": true}, nil) },
				func() { e.ok("POST", e.root, "identity/entity/name/"+ent1, map[string]any{"disabled": false}, nil) }},
			{"allowed_roles=* on a DB connection", "database/config/tenant-a differs",
				func() { e.ok("POST", e.root, "database/config/tenant-a", map[string]any{"allowed_roles": "*"}, nil) },
				func() {
					e.ok("POST", e.root, "database/config/tenant-a", map[string]any{"allowed_roles": "tenant-a.*"}, nil)
				}},
			{"extra ACL policy", `unexpected ACL policy "evil"`,
				func() {
					e.ok("POST", e.root, "sys/policies/acl/evil", map[string]string{"policy": `path "*" { capabilities = ["read"] }`}, nil)
				},
				func() { e.ok("DELETE", e.root, "sys/policies/acl/evil", nil, nil) }},
			{"extra JWT role", `unexpected JWT role "evil"`,
				func() { e.ok("POST", e.root, "auth/jwt/role/evil", JWTRole(RoleRotator), nil) },
				func() { e.ok("DELETE", e.root, "auth/jwt/role/evil", nil, nil) }},
			{"extra DB role", `unexpected database role "tenant-a.evil.reporting"`,
				func() {
					e.ok("POST", e.root, "database/roles/tenant-a.evil.reporting", DBRole("tenant-a", "60s", "120s"), nil)
				},
				func() { e.ok("DELETE", e.root, "database/roles/tenant-a.evil.reporting", nil, nil) }},
			{"extra auth mount", `unexpected auth mount "userpass/"`,
				func() { e.ok("POST", e.root, "sys/auth/userpass", map[string]any{"type": "userpass"}, nil) },
				func() { e.ok("DELETE", e.root, "sys/auth/userpass", nil, nil) }},
		} {
			tc.tamper()
			_, err := e.prov.Run(ctx)
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Errorf("%s: Provision returned %v, want error containing %q", tc.name, err, tc.want)
			} else {
				t.Logf("refused (%s): %v", tc.name, err)
			}
			tc.revert()
			if _, err := e.prov.Run(ctx); err != nil {
				t.Fatalf("%s: Provision after revert: %v", tc.name, err)
			}
		}
	})

	t.Run("db_query_with_dynamic_credentials_revoked_after_use", func(t *testing.T) {
		code, res, _ := do("agent-1", Request{Op: OpDBQuery, Target: "reporting", Query: "count_orders"})
		if code != 200 || len(res.Rows) != 1 || res.Rows[0][0] != "3" {
			t.Fatalf("count_orders: %d %+v", code, res)
		}
		code, res, _ = do("agent-1", Request{Op: OpDBQuery, Target: "reporting", Query: "orders_over", Args: []string{"15"}})
		if code != 200 || res.Rows[0][0] != "2" {
			t.Fatalf("orders_over: %d %+v", code, res)
		}
		code, res, _ = do("agent-9", Request{Op: OpDBQuery, Target: "reporting", Query: "count_orders"})
		if code != 200 || res.Rows[0][0] != "5" {
			t.Fatalf("tenant-b count: %d %+v", code, res)
		}
		code, res, _ = do("agent-1", whoami)
		if code != 200 || !strings.HasPrefix(res.Rows[0][0], "v-") {
			t.Fatalf("whoami: %d %+v", code, res)
		}
		user := res.Rows[0][0]
		t.Logf("broker used dynamic PostgreSQL user %s", user)
		if !eventually(5*time.Second, func() bool { return !e.roleExists(user) }) {
			t.Fatalf("dynamic user %s still exists after the operation (lease not revoked)", user)
		}
		if n := len(br.Outstanding("agent-1")); n != 0 {
			t.Fatalf("%d vault tokens left unrevoked after operations", n)
		}
	})

	t.Run("http_call_injects_bearer_and_never_returns_it", func(t *testing.T) {
		code, res, _ := do("agent-1", Request{Op: OpHTTPCall, Target: "billing"})
		if code != 200 || res.Status != 200 || !strings.Contains(res.Body, "hello tenant-a") {
			t.Fatalf("http.call: %d %+v", code, res)
		}
		if strings.Contains(res.Body, canary["tenant-a"]) || !strings.Contains(res.Body, "[REDACTED]") {
			t.Fatalf("credential reflected by upstream reached the agent: %q", res.Body)
		}
		if code, res, _ = do("agent-9", Request{Op: OpHTTPCall, Target: "billing"}); code != 200 || !strings.Contains(res.Body, "hello tenant-b") {
			t.Fatalf("tenant-b http.call used the wrong tenant's secret: %d %+v", code, res)
		}
	})

	t.Run("capability_is_required_and_bound", func(t *testing.T) {
		q := Request{Op: OpDBQuery, Target: "reporting", Query: "count_orders"}
		resA := resOf("tenant-a", "agent-1", q)
		reused := authz.Grant(OpDBQuery, resA)
		if c, _, _ := doCap("agent-1", q, reused); c != 200 {
			t.Fatalf("positive control: %d", c)
		}
		for name, tc := range map[string]struct {
			agent string
			r     Request
			cap   []byte
		}{
			"no capability":                    {"agent-1", q, nil},
			"reused single-use capability":     {"agent-1", q, reused},
			"capability for another query":     {"agent-1", whoami, authz.Grant(OpDBQuery, resA)},
			"capability for other arguments":   {"agent-1", Request{Op: OpDBQuery, Target: "reporting", Query: "orders_over", Args: []string{"0"}}, authz.Grant(OpDBQuery, resOf("tenant-a", "agent-1", Request{Target: "reporting", Query: "orders_over", Args: []string{"15"}}))},
			"other tenant's resource":          {"agent-1", q, authz.Grant(OpDBQuery, resOf("tenant-b", "agent-1", q))},
			"agent-1's capability on agent-2":  {"agent-2", q, authz.Grant(OpDBQuery, resA)},
			"raw secret read (no such op)":     {"agent-1", Request{Op: "kv.read", Target: "billing-token"}, authz.Grant("kv.read", "tenant-a/agent-1/billing-token/#")},
			"credential hand-out (no such op)": {"agent-1", Request{Op: "database.creds", Target: "reporting"}, authz.Grant("database.creds", "x")},
			"unassigned http target":           {"agent-2", Request{Op: OpHTTPCall, Target: "billing"}, authz.Grant(OpHTTPCall, resOf("tenant-a", "agent-2", Request{Target: "billing"}))},
		} {
			if c, _, msg := doCap(tc.agent, tc.r, tc.cap); c != 403 {
				t.Errorf("%s: %d %q, want 403", name, c, msg)
			}
		}
	})

	// The VAULT F1 regression (compromised broker asks the identity source for
	// a workload it holds no capability for) runs against the real
	// capability-verifying issuer in services/control/internal/brokerauth
	// (TestF1CapabilityBoundIdentity); this package cannot import it. Here,
	// forged_or_misused_identity_tokens_rejected shows the OpenBao side: an
	// agent-op JWT without a capability binding is refused at login.

	// From here the test plays an attacker who obtained the broker's vault
	// token for one scope (broker memory disclosure).
	tokDB, _ := e.leak(RoleAgentOp, Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "reporting"})
	tokKV, _ := e.leak(RoleAgentOp, Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", KV: "billing-token"})

	t.Run("leaked_agent_token_reaches_only_its_one_scope", func(t *testing.T) {
		probes := []struct {
			tok, method, path string
			body              any
		}{
			{tokDB, "GET", "kv/data/tenant-a/billing-token", nil}, // db-scoped token: no kv
			{tokDB, "GET", "kv/data/tenant-b/billing-token", nil},
			{tokDB, "GET", "database/creds/tenant-a.agent-2.reporting", nil}, // same tenant, other agent
			{tokDB, "GET", "database/creds/tenant-b.agent-9.reporting", nil}, // other tenant
			{tokDB, "GET", "database/creds/tenant-a.agent-1.short", nil},     // same agent, other db
			{tokDB, "GET", "database/config/tenant-a", nil},
			{tokDB, "POST", "database/rotate-root/tenant-a", map[string]any{}},
			{tokDB, "POST", "database/roles/tenant-a.agent-1.reporting", map[string]any{"db_name": "tenant-a", "creation_statements": []string{`CREATE ROLE "{{name}}" SUPERUSER LOGIN PASSWORD '{{password}}';`}}},
			{tokDB, "POST", "sys/policies/acl/agent-db", map[string]string{"policy": `path "*" { capabilities = ["sudo","read","update","create","delete","list"] }`}},
			{tokDB, "POST", "auth/jwt-agent/role/agent-db", map[string]any{"token_policies": []string{"root"}}},
			{tokDB, "POST", "auth/jwt-agent/config", map[string]any{"jwt_validation_pubkeys": []string{"x"}}},
			{tokDB, "POST", "auth/jwt/config", map[string]any{"jwt_validation_pubkeys": []string{"x"}}},
			{tokDB, "POST", "auth/token/create", map[string]any{"policies": []string{"agent-kv"}}},
			{tokDB, "POST", "identity/lookup/entity", map[string]string{"alias_name": "tenant-b/agent-9/db/reporting", "alias_mount_accessor": e.jwtAcc}},
			{tokDB, "POST", "identity/entity-alias", map[string]any{"name": "tenant-b/agent-9/db/reporting", "mount_accessor": e.jwtAcc}},
			{tokDB, "POST", "sys/leases/revoke-prefix/database/creds/tenant-a.agent-2.reporting", nil},
			{tokDB, "POST", "sys/leases/renew", map[string]any{"lease_id": "database/creds/x/y"}},
			{tokDB, "GET", "sys/leases/lookup/database/creds/tenant-a.agent-2.reporting?list=true", nil},
			{tokDB, "POST", "sys/mounts/evil", map[string]any{"type": "kv"}},
			{tokDB, "POST", "sys/auth/evil", map[string]any{"type": "userpass"}},
			{tokDB, "GET", "auth/token/lookup-self", nil}, // default policy removed
			{tokDB, "POST", "auth/token/renew-self", map[string]any{"increment": "24h"}},
			{tokKV, "GET", "kv/data/tenant-b/billing-token", nil},
			{tokKV, "GET", "kv/data/tenant-a/other-secret", nil},
			{tokKV, "GET", "kv/metadata/tenant-a/billing-token", nil},
			{tokKV, "POST", "kv/data/tenant-a/billing-token", map[string]any{"data": map[string]string{"token": "attacker"}}},
			{tokKV, "GET", "database/creds/tenant-a.agent-1.reporting", nil}, // kv-scoped token: no db
		}
		for _, p := range probes {
			var out map[string]any
			if c := e.call(p.method, p.tok, p.path, p.body, &out); c != 403 {
				t.Errorf("OVER-SCOPE not denied by ACL: %s %s -> %d", p.method, p.path, c)
			}
		}
		// Positive controls: the single thing each token may do.
		if c, code := e.creds(tokDB, "tenant-a.agent-1.reporting"); code != 200 || c.LeaseDuration > 60 {
			t.Fatalf("positive control db creds: %d ttl=%d", code, c.LeaseDuration)
		}
		if c := e.call("GET", tokKV, "kv/data/tenant-a/billing-token", nil, nil); c != 200 {
			t.Fatalf("positive control kv: %d", c)
		}
		t.Logf("%d over-scope probes denied; positive controls allowed", len(probes))
	})

	t.Run("leaked_db_credentials_are_bounded_by_postgres", func(t *testing.T) {
		c, code := e.creds(tokDB, "tenant-a.agent-1.reporting")
		if code != 200 {
			t.Fatalf("creds: %d", code)
		}
		conn, err := e.pgAs(c.Data.Username, c.Data.Password)
		if err != nil {
			t.Fatal(err)
		}
		defer conn.Close(context.Background())
		// A table the owner creates after provisioning is readable too
		// (ALTER DEFAULT PRIVILEGES in the shipped tenant SQL).
		e.owner("CREATE TABLE tenant_a.later(i int); INSERT INTO tenant_a.later VALUES (1)")
		if _, err := conn.Exec(context.Background(), "SELECT * FROM tenant_a.later"); err != nil {
			t.Errorf("table created after provisioning not readable: %v", err)
		}
		for _, q := range []string{
			"SELECT count(*) FROM tenant_b.orders",
			"CREATE TABLE tenant_a.x(i int)",
			"INSERT INTO tenant_a.orders VALUES (99, 1)",
			"SET ROLE bao_root_tenant_a",
			"ALTER ROLE current_user SUPERUSER",
		} {
			if _, err := conn.Exec(context.Background(), q); sqlState(err) == "" {
				t.Errorf("DB allowed %q (err=%v)", q, err)
			}
		}
	})

	t.Run("misconfigured_role_cannot_use_other_tenant_connection", func(t *testing.T) {
		// MISCONFIGURATION (root, provisioning mistake): a tenant-a-named role
		// pointing at tenant-b's connection. allowed_roles must refuse it.
		e.ok("POST", e.root, "database/roles/tenant-a.agent-1.evil", DBRole("tenant-b", "60s", "120s"), nil)
		defer e.ok("DELETE", e.root, "database/roles/tenant-a.agent-1.evil", nil, nil)
		if _, code := e.creds(e.root, "tenant-a.agent-1.evil"); code < 400 {
			t.Fatalf("allowed_roles did not stop a cross-tenant role: %d", code)
		}
	})

	t.Run("forged_or_misused_identity_tokens_rejected", func(t *testing.T) {
		_, evil, _ := ed25519.GenerateKey(rand.Reader)
		w := Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "reporting"}
		good, _ := e.mint(w)
		e.secrets = append(e.secrets, good)
		now := time.Now().Unix()
		claims := func(mod func(map[string]any)) map[string]any {
			c := map[string]any{"iss": "blackbox-supervisor", "sub": w.Subject(), "aud": "openbao", "iat": now, "nbf": now, "exp": now + 60,
				"bb_role": RoleAgentDB, "tenant": "tenant-a", "agent": "agent-1", "db": "reporting",
				"bb_cap": newCapID(), "bb_op": OpDBQuery}
			if mod != nil {
				mod(c)
			}
			return c
		}
		sign := func(k ed25519.PrivateKey, c map[string]any) string { s, _ := SignJWT(k, c); return s }
		// Positive control: the template itself logs in, so each case below is
		// refused for its one change.
		tok, _, err := LoginJWT(context.Background(), e.hc, e.addr, RoleAgentDB, sign(e.issuer.agent, claims(nil)))
		if err != nil {
			t.Fatalf("positive control: %v", err)
		}
		e.secrets = append(e.secrets, tok)
		e.call("POST", tok, "auth/token/revoke-self", nil, nil)
		// Review round 2 item 5: an agent-db JWT that also carries a kv claim
		// (bound claims cannot forbid an extra claim) still reaches no KV path,
		// because the agent-db policy has none; and the reverse for agent-kv.
		both := sign(e.issuer.agent, claims(func(c map[string]any) { c["kv"] = "billing-token" }))
		if tok, _, err := LoginJWT(context.Background(), e.hc, e.addr, RoleAgentDB, both); err != nil {
			t.Errorf("positive control agent-db with an extra kv claim: %v", err)
		} else {
			e.secrets = append(e.secrets, tok)
			if c := e.call("GET", tok, "kv/data/tenant-a/billing-token", nil, nil); c != 403 {
				t.Errorf("agent-db token with an extra kv claim read KV: %d", c)
			}
			e.call("POST", tok, "auth/token/revoke-self", nil, nil)
		}
		bothKV := sign(e.issuer.agent, claims(func(c map[string]any) { c["bb_role"], c["bb_op"], c["kv"] = RoleAgentKV, OpHTTPCall, "billing-token" }))
		if tok, _, err := LoginJWT(context.Background(), e.hc, e.addr, RoleAgentKV, bothKV); err != nil {
			t.Errorf("positive control agent-kv with an extra db claim: %v", err)
		} else {
			e.secrets = append(e.secrets, tok)
			if c := e.call("GET", tok, "database/creds/tenant-a.agent-1.reporting", nil, nil); c != 403 {
				t.Errorf("agent-kv token with an extra db claim minted DB credentials: %d", c)
			}
			e.call("POST", tok, "auth/token/revoke-self", nil, nil)
		}
		for name, tc := range map[string]struct{ role, jwt string }{
			// VAULT F1, OpenBao side: an agent-op JWT must carry a capability binding.
			"no capability binding (bb_cap absent)": {RoleAgentDB, sign(e.issuer.agent, claims(func(c map[string]any) { delete(c, "bb_cap") }))},
			"bb_cap not capability-id shaped":       {RoleAgentDB, sign(e.issuer.agent, claims(func(c map[string]any) { c["bb_cap"] = "any" }))},
			"no brokered operation (bb_op absent)":  {RoleAgentDB, sign(e.issuer.agent, claims(func(c map[string]any) { delete(c, "bb_op") }))},
			"bb_op not a brokered operation":        {RoleAgentDB, sign(e.issuer.agent, claims(func(c map[string]any) { c["bb_op"] = "kv.read" }))},
			"attacker key":                          {RoleAgentDB, sign(evil, claims(nil))},
			// F1 review F-A: OpenBao enforces the key split between the two mounts.
			"operator (rotator) key signs agent-op": {RoleAgentDB, sign(e.issuer.Key, claims(nil))},
			"agent key signs lease-admin": {RoleLeaseAdmin, sign(e.issuer.agent, map[string]any{"iss": "blackbox-supervisor", "sub": "ops/lease-admin",
				"aud": "openbao", "iat": now, "nbf": now, "exp": now + 60, "bb_role": RoleLeaseAdmin})},
			"db claims on the kv role":     {RoleAgentKV, sign(e.issuer.agent, claims(func(c map[string]any) { c["bb_role"] = RoleAgentKV }))},
			"db role without db claim":     {RoleAgentDB, sign(e.issuer.agent, claims(func(c map[string]any) { delete(c, "db"); c["kv"] = "billing-token" }))},
			"attacker key as lease-admin":  {RoleLeaseAdmin, sign(evil, claims(func(c map[string]any) { c["bb_role"] = RoleLeaseAdmin }))},
			"wrong audience":               {RoleAgentDB, sign(e.issuer.agent, claims(func(c map[string]any) { c["aud"] = "other" }))},
			"wrong issuer":                 {RoleAgentDB, sign(e.issuer.agent, claims(func(c map[string]any) { c["iss"] = "evil" }))},
			"expired":                      {RoleAgentDB, sign(e.issuer.agent, claims(func(c map[string]any) { c["exp"] = now - 30; c["iat"] = now - 90; c["nbf"] = now - 90 }))},
			"not yet valid":                {RoleAgentDB, sign(e.issuer.agent, claims(func(c map[string]any) { c["nbf"] = now + 300; c["exp"] = now + 400 }))},
			"agent-op token for lease-adm": {RoleLeaseAdmin, good},
			"agent-op token for rotator":   {RoleRotator, good},
			"alg none": {RoleAgentDB, func() string {
				p := strings.Split(good, ".")
				return "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0." + p[1] + "."
			}()},
		} {
			if _, _, err := LoginJWT(context.Background(), e.hc, e.addr, tc.role, tc.jwt); err == nil {
				t.Errorf("%s: login succeeded", name)
			}
		}
	})

	t.Run("lease_ttl_expires_and_renew_is_capped", func(t *testing.T) {
		// PROVISIONING (root): a short-TTL role for this test only; removed at
		// the end so Provision's "no unexpected roles" check stays meaningful.
		e.ok("POST", e.root, "database/roles/tenant-a.agent-1.short", DBRole("tenant-a", "3s", "6s"), nil)
		defer e.ok("DELETE", e.root, "database/roles/tenant-a.agent-1.short", nil, nil)
		tok, _ := e.leak(RoleAgentOp, Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "short"})
		c, code := e.creds(tok, "tenant-a.agent-1.short")
		if code != 200 || c.LeaseDuration > 3 {
			t.Fatalf("short creds: %d ttl=%d", code, c.LeaseDuration)
		}
		var rn struct {
			LeaseDuration int `json:"lease_duration"`
		}
		// OBSERVE (root): the cap is an OpenBao property of the role's max_ttl;
		// no broker identity holds sys/leases/renew.
		e.ok("POST", e.root, "sys/leases/renew", map[string]any{"lease_id": c.LeaseID, "increment": 3600}, &rn)
		t.Logf("renew requested 3600s, granted %ds (max_ttl 6s)", rn.LeaseDuration)
		if rn.LeaseDuration > 6 {
			t.Fatalf("renew exceeded max_ttl: %d", rn.LeaseDuration)
		}
		if !eventually(20*time.Second, func() bool {
			conn, err := e.pgAs(c.Data.Username, c.Data.Password)
			if err == nil {
				conn.Close(context.Background())
			}
			return err != nil
		}) {
			t.Fatal("dynamic credentials still work after max_ttl")
		}
		if e.roleExists(c.Data.Username) {
			t.Error("expired dynamic role not dropped")
		}
	})

	t.Run("observation_role_delete_does_not_revoke_tokens", func(t *testing.T) {
		// PROVISIONING (root): a throwaway role with the same binding.
		e.ok("POST", e.root, "auth/jwt-agent/role/agent-db-tmp", with(JWTRole(RoleAgentDB), "bound_claims", map[string]any{"bb_role": RoleAgentDB}), nil)
		tok, acc := e.leak("agent-db-tmp", Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-2", DB: "reporting"})
		e.ok("DELETE", e.root, "auth/jwt-agent/role/agent-db-tmp", nil, nil)
		_, code := e.creds(tok, "tenant-a.agent-2.reporting")
		t.Logf("OBSERVED: creds with a token whose JWT role was deleted -> HTTP %d", code)
		if code != 200 {
			t.Errorf("behaviour changed (now %d): update docs/security/vault.md D1", code)
		}
		la, _ := e.leak(RoleLeaseAdmin, Workload{Role: RoleLeaseAdmin})
		e.ok("POST", la, "auth/token/revoke-accessor", map[string]string{"accessor": acc}, nil)
		if _, code := e.creds(tok, "tenant-a.agent-2.reporting"); code != 403 {
			t.Errorf("explicitly revoked token still works: %d", code)
		}
	})

	t.Run("terminate_revokes_tokens_leases_and_identity", func(t *testing.T) {
		// A token the broker does not know about (lost replica / leak) plus a
		// live DB session on its credentials.
		lk, _ := e.leak(RoleAgentOp, Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-k", DB: "reporting"})
		ck, code := e.creds(lk, "tenant-a.agent-k.reporting")
		if code != 200 {
			t.Fatalf("creds: %d", code)
		}
		live, err := e.pgAs(ck.Data.Username, ck.Data.Password)
		if err != nil {
			t.Fatal(err)
		}
		defer live.Close(context.Background())
		// An operation in flight inside the broker (upstream blocks).
		type outcome struct {
			code int
			msg  string
		}
		done := make(chan outcome, 1)
		go func() { c, _, m := do("agent-k", Request{Op: OpHTTPCall, Target: "slow"}); done <- outcome{c, m} }()
		if !eventually(5*time.Second, func() bool { return up.inSlow.Load() > 0 }) {
			t.Fatal("in-flight op did not start")
		}
		inflight := br.Outstanding("agent-k")
		if len(inflight) != 1 {
			t.Fatalf("outstanding tokens: %d", len(inflight))
		}
		start := time.Now()
		if err := br.Terminate(context.Background(), "agent-k"); err != nil {
			t.Fatalf("terminate: %v", err)
		}
		t.Logf("terminate completed in %s", time.Since(start).Round(time.Millisecond))
		// OBSERVE (root) BEFORE the op is unblocked, so the op's own deferred
		// revoke-self cannot be what revoked it: only Terminate can have.
		if c := e.call("POST", e.root, "auth/token/lookup-accessor", map[string]string{"accessor": inflight[0]}, nil); c < 400 {
			t.Errorf("in-flight broker token still valid after terminate: %d", c)
		}
		up.unblock()
		// The upstream call itself may complete (documented window), but its
		// result must be withheld from the terminated agent.
		if o := <-done; o.code != 403 || o.msg != ErrTerminated.Error() {
			t.Errorf("in-flight op result returned after terminate: %d %q", o.code, o.msg)
		}
		// The lease-admin identity can never re-enable a terminated identity.
		la, _ := e.leak(RoleLeaseAdmin, Workload{Role: RoleLeaseAdmin})
		var kEnt struct{ Data struct{ ID string } }
		e.ok("GET", la, "identity/entity/name/"+EntityName(Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-k", DB: "reporting"}), nil, &kEnt)
		if c := e.call("POST", la, "identity/entity/id/"+kEnt.Data.ID, map[string]any{"disabled": false}, nil); c != 403 {
			t.Errorf("lease-admin re-enabled a terminated identity: %d", c)
		}
		if _, code := e.creds(lk, "tenant-a.agent-k.reporting"); code < 400 {
			t.Errorf("unknown token of the terminated identity still mints credentials: %d", code)
		}
		if conn, err := e.pgAs(ck.Data.Username, ck.Data.Password); err == nil {
			conn.Close(context.Background())
			t.Error("dynamic credentials of the terminated agent still log in")
		}
		if _, err := live.Exec(context.Background(), "SELECT 1"); err == nil {
			t.Error("live DB session of the terminated agent survived")
		}
		if c, _, msg := do("agent-k", whoami); c != 403 || msg != ErrTerminated.Error() {
			t.Errorf("broker after terminate: %d %q", c, msg)
		}
		// A broker replica that never heard of the termination: OpenBao still
		// refuses because the identity is disabled.
		br2, err := New(cfg)
		if err != nil {
			t.Fatal(err)
		}
		r := whoami
		r.Cap = authz.Grant(OpDBQuery, resOf("tenant-a", "agent-k", r))
		if _, err := br2.Do(context.Background(), "agent-k", r); !errors.Is(err, ErrBackend) {
			t.Errorf("stale replica after terminate: %v", err)
		}
		// Positive control: other agents in the tenant are unaffected.
		if c, _, _ := do("agent-2", whoami); c != 200 {
			t.Errorf("agent-2 affected by agent-k termination: %d", c)
		}
	})

	t.Run("terminate_covers_scope_that_never_logged_in", func(t *testing.T) {
		// agent-z never ran an operation, so no token of it ever existed.
		if err := br.Terminate(context.Background(), "agent-z"); err != nil {
			t.Fatalf("terminate: %v", err)
		}
		// A JWT for agent-z obtained afterwards (stale replica, leaked JWT):
		// the pre-provisioned entity is disabled, so the token is useless.
		jwt, _ := e.mint(Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-z", DB: "reporting"})
		e.secrets = append(e.secrets, jwt)
		tok, _, err := LoginJWT(context.Background(), e.hc, e.addr, RoleAgentDB, jwt)
		if err != nil {
			t.Logf("OBSERVED: login for a disabled entity is refused (%v)", err)
			return
		}
		e.secrets = append(e.secrets, tok)
		if _, code := e.creds(tok, "tenant-a.agent-z.reporting"); code != 403 {
			t.Errorf("never-used scope of a terminated agent still mints credentials: %d", code)
		}
	})

	t.Run("terminate_refuses_entity_without_the_scope_alias", func(t *testing.T) {
		// A login for agent-y happens BEFORE it is provisioned, so OpenBao
		// auto-creates an entity holding the alias. Then (MISCONFIGURATION,
		// root) an entity with the expected name exists but without the alias.
		wy := Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-y", DB: "reporting"}
		e.leak(RoleAgentOp, wy)
		e.ok("POST", e.root, "identity/entity", map[string]any{"name": EntityName(wy)}, nil)
		cfgY := cfg
		cfgY.Agents = map[string]Agent{}
		for k, v := range cfg.Agents {
			cfgY.Agents[k] = v
		}
		cfgY.Agents["agent-y"] = Agent{Tenant: "tenant-a", DBs: map[string]bool{"reporting": true}}
		bY, err := New(cfgY)
		if err != nil {
			t.Fatal(err)
		}
		err = bY.Terminate(context.Background(), "agent-y")
		if err == nil || !strings.Contains(err.Error(), "does not hold alias") {
			t.Fatalf("terminate reported %v for an entity that does not hold the scope's alias", err)
		}
		t.Logf("terminate refused: %v", err)
		// Provision refuses the same situation instead of reporting success.
		p := e.prov
		p.Agents = map[string]Agent{"agent-y": cfgY.Agents["agent-y"]}
		if _, err := p.Run(context.Background()); err == nil || !strings.Contains(err.Error(), "bound to another entity") {
			t.Fatalf("provision with a pre-existing foreign alias: %v", err)
		}
	})

	t.Run("operator_identities_cannot_use_secrets_or_escalate", func(t *testing.T) {
		la, _ := e.leak(RoleLeaseAdmin, Workload{Role: RoleLeaseAdmin})
		rot, _ := e.leak(RoleRotator, Workload{Role: RoleRotator})
		var ent struct{ Data struct{ ID string } }
		e.ok("GET", la, "identity/entity/name/"+EntityName(Workload{Role: RoleAgentOp, Tenant: "tenant-a", Agent: "agent-1", DB: "reporting"}), nil, &ent)
		if ent.Data.ID == "" {
			t.Fatal("agent-1 entity not pre-provisioned")
		}
		ent1 := "identity/entity/id/" + ent.Data.ID
		// lease-admin cannot create entities (update-by-name would create).
		if c := e.call("POST", la, "identity/entity/name/brand-new-entity", map[string]any{"disabled": true}, nil); c != 403 {
			t.Errorf("lease-admin can create/update entities by name: %d", c)
		}
		if c := e.call("POST", la, "identity/entity/id/00000000-0000-0000-0000-000000000000", map[string]any{"disabled": true}, nil); c < 400 {
			t.Errorf("lease-admin created an entity by id: %d", c)
		}
		for _, p := range []struct {
			tok, method, path string
			body              any
		}{
			{la, "GET", "kv/data/tenant-a/billing-token", nil},
			{la, "GET", "database/creds/tenant-a.agent-1.reporting", nil},
			{la, "POST", ent1, map[string]any{"policies": []string{"rotator", "agent-db"}}},
			{la, "POST", ent1, map[string]any{"metadata": map[string]string{"tenant": "tenant-b"}}},
			{la, "POST", ent1, map[string]any{"disabled": false}},
			{la, "POST", ent1, map[string]any{"disabled": true, "policies": []string{"agent-db"}}},
			{la, "POST", "identity/lookup/entity", map[string]string{"name": "tenant-a.agent-1.db.reporting"}},
			{la, "POST", "sys/leases/renew", map[string]any{"lease_id": "database/creds/x/y"}},
			{la, "POST", "sys/policies/acl/lease-admin", map[string]string{"policy": `path "*" { capabilities = ["sudo","read"] }`}},
			{la, "POST", "auth/token/create", map[string]any{}},
			{rot, "GET", "kv/data/tenant-a/billing-token", nil},
			{rot, "GET", "database/creds/tenant-a.agent-1.reporting", nil},
			{rot, "GET", "database/config/tenant-a", nil},
			{rot, "POST", "database/roles/tenant-a.agent-1.reporting", map[string]any{"db_name": "tenant-a"}},
			{rot, "GET", "kv/data/tenant-a/other-secret", nil},
			{rot, "POST", "kv/data/tenant-a/other-secret", map[string]any{"data": map[string]string{"x": "y"}}}, // not a registry secret
			{rot, "DELETE", "kv/metadata/tenant-a/billing-token", nil},
			{rot, "POST", "kv/destroy/tenant-a/billing-token", map[string]any{"versions": []int{1}}},
		} {
			if c := e.call(p.method, p.tok, p.path, p.body, nil); c != 403 {
				t.Errorf("OPERATOR OVER-SCOPE not denied by ACL: %s %s -> %d", p.method, p.path, c)
			}
		}
	})

	t.Run("rotation_old_credentials_stop_working", func(t *testing.T) {
		rot := Rotator{BaoAddr: e.addr, Identity: e.issuer, AllowInsecureTransport: true}
		// DB engine root credential (shipped Rotator, rotator identity).
		if err := rot.RotateDBRoot(context.Background(), "tenant-a"); err != nil {
			t.Fatal(err)
		}
		if conn, err := e.pgAs("bao_root_tenant_a", e.rootPW["tenant-a"]); err == nil {
			conn.Close(context.Background())
			t.Error("old DB root password still works after rotate-root")
		} else {
			t.Logf("old root password after rotate-root: SQLSTATE %s", sqlState(err))
		}
		var cfgOut map[string]any
		e.ok("GET", e.root, "database/config/tenant-a", nil, &cfgOut) // OBSERVE (root): password never returned
		if bs, _ := json.Marshal(cfgOut); strings.Contains(string(bs), e.rootPW["tenant-a"]) || strings.Contains(string(bs), `"password"`) {
			t.Error("database config read returns a password")
		}
		if c, res, _ := do("agent-1", Request{Op: OpDBQuery, Target: "reporting", Query: "count_orders"}); c != 200 || res.Rows[0][0] != "3" {
			t.Errorf("broker after root rotation: %d %+v", c, res)
		}
		// Static secret (upstream bearer): the upstream issues a new token,
		// the rotator writes it, the old one is retired upstream.
		old, fresh := canary["tenant-a"], "bbcanary-a2-"+randHex(16)
		e.secrets = append(e.secrets, fresh)
		up.set(fresh, "tenant-a")
		if err := rot.RotateSecret(context.Background(), "tenant-a", "billing-token", fresh); err != nil {
			t.Fatal(err)
		}
		up.drop(old)
		if c, res, _ := do("agent-1", Request{Op: OpHTTPCall, Target: "billing"}); c != 200 || res.Status != 200 || strings.Contains(res.Body, fresh) {
			t.Errorf("broker after kv rotation: %d %+v", c, res)
		}
		req, _ := http.NewRequest("GET", up.srv.URL+"/billing", nil)
		req.Header.Set("Authorization", "Bearer "+old)
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 401 {
			t.Errorf("old bearer after rotation: %d", resp.StatusCode)
		}
	})

	t.Run("no_secret_in_broker_logs_or_responses", func(t *testing.T) {
		logMu.Lock()
		all := logs.String()
		logMu.Unlock()
		respMu.Lock()
		all += responses.String()
		respMu.Unlock()
		for _, v := range e.secrets {
			if v != "" && strings.Contains(all, v) {
				t.Errorf("secret value (len %d) leaked into broker logs/responses", len(v))
			}
		}
		t.Logf("checked %d secret values against %d bytes of broker logs+responses: %d allow, %d deny",
			len(e.secrets), len(all), strings.Count(all, `"decision":"allow"`), strings.Count(all, `"decision":"deny"`))
	})
}

// with returns a copy of def with one extra field (a tamper that a partial
// update would leave behind).
func with(def map[string]any, k string, v any) map[string]any {
	out := map[string]any{k: v}
	for kk, vv := range def {
		out[kk] = vv
	}
	return out
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(p []byte) (int, error) { return f(p) }
