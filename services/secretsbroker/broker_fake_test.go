package secretsbroker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeBao is a minimal OpenBao stand-in for unit tests of broker plumbing
// (redirects, accessor bookkeeping, response handling). Security behaviour of
// the real OpenBao is tested in broker_bao_test.go.
type fakeBao struct {
	srv            *httptest.Server
	n              atomic.Int32
	revokeAccCode  atomic.Int32
	credsRedirect  string
	secret         string
	mu             sync.Mutex
	revokedAccess  []string
	disabledEntity []string
}

func newFakeBao(t *testing.T) *fakeBao {
	f := &fakeBao{secret: "bbcanary-fake-" + strings.Repeat("z", 20)}
	f.revokeAccCode.Store(204)
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/v1/")
		switch {
		case p == "auth/jwt/login", p == "auth/jwt-agent/login":
			n := f.n.Add(1)
			fmt.Fprintf(w, `{"auth":{"client_token":"faketok-%d-xxxxxxxxxxxxxxxx","accessor":"acc-%d"}}`, n, n)
		case p == "auth/token/revoke-self", strings.HasPrefix(p, "sys/leases/revoke-prefix/"):
			w.WriteHeader(204)
		case p == "auth/token/revoke-accessor":
			f.mu.Lock()
			f.revokedAccess = append(f.revokedAccess, p)
			f.mu.Unlock()
			w.WriteHeader(int(f.revokeAccCode.Load()))
		case strings.HasPrefix(p, "identity/entity/name/"):
			n := strings.TrimPrefix(p, "identity/entity/name/")
			fmt.Fprintf(w, `{"data":{"id":"id-%s","aliases":[{"name":%q,"mount_accessor":"acc-jwt"}]}}`, n, strings.ReplaceAll(n, ".", "/"))
		case strings.HasPrefix(p, "identity/entity/id/"):
			f.mu.Lock()
			f.disabledEntity = append(f.disabledEntity, strings.TrimPrefix(p, "identity/entity/id/"))
			f.mu.Unlock()
			w.WriteHeader(204)
		case strings.HasPrefix(p, "kv/data/"):
			fmt.Fprintf(w, `{"data":{"data":{"token":%q}}}`, f.secret)
		case strings.HasPrefix(p, "database/creds/") && f.credsRedirect != "":
			http.Redirect(w, r, f.credsRedirect+r.URL.Path, http.StatusTemporaryRedirect)
		default:
			w.WriteHeader(404)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func fakeBroker(t *testing.T, f *fakeBao, upstreamURL string) (*Broker, *grantAuthorizer) {
	t.Helper()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	g := newGrants()
	b, err := New(Config{
		BaoAddr: f.srv.URL, JWTMountAccessor: "acc-jwt", AllowInsecureTransport: true, Authz: g,
		Identity: testIssuer{&JWTIssuer{Key: priv, Issuer: "i", Audience: "openbao", TTL: time.Minute}, priv},
		Agents: map[string]Agent{"agent-1": {Tenant: "tenant-a", DBs: map[string]bool{"reporting": true},
			HTTP: map[string]bool{"billing": true, "slow": true}}},
		DBs: map[string]DBTarget{"tenant-a/reporting": {DSN: "postgres://127.0.0.1:1/x", Queries: map[string]string{"q": "SELECT 1"}}},
		HTTP: map[string]HTTPTarget{
			"tenant-a/billing": {URL: upstreamURL + "/billing", Secret: "billing-token"},
			"tenant-a/slow":    {URL: upstreamURL + "/slow", Secret: "billing-token"},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	return b, g
}

func grantFor(g *grantAuthorizer, r Request) Request {
	r.Cap = g.Grant(r.Op, resOf("tenant-a", "agent-1", r))
	return r
}

func TestNewRejectsUnsafeConfig(t *testing.T) {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	base := func() Config {
		return Config{BaoAddr: "https://bao.internal:8200", JWTMountAccessor: "acc-jwt", Authz: newGrants(), Identity: &JWTIssuer{Key: priv},
			DBs:    map[string]DBTarget{"tenant-a/reporting": {DSN: "postgres://db.internal:5432/x?sslmode=verify-full"}},
			Agents: map[string]Agent{"agent-1": {Tenant: "tenant-a", DBs: map[string]bool{"reporting": true}, HTTP: map[string]bool{"billing": true}}},
			HTTP:   map[string]HTTPTarget{"tenant-a/billing": {URL: "https://api.example/x", Secret: "billing-token"}}}
	}
	if _, err := New(base()); err != nil {
		t.Fatalf("positive control: %v", err)
	}
	for name, mod := range map[string]func(*Config){
		"plain http OpenBao": func(c *Config) { c.BaoAddr = "http://bao.internal:8200" },
		"plain http upstream": func(c *Config) {
			c.HTTP["tenant-a/billing"] = HTTPTarget{URL: "http://api.example/x", Secret: "billing-token"}
		},
		"no authorizer": func(c *Config) { c.Authz = nil },
		"tenant with traversal": func(c *Config) {
			c.Agents["agent-1"] = Agent{Tenant: "tenant-a/../tenant-b", DBs: map[string]bool{"reporting": true}}
		},
		"agent wildcard":      func(c *Config) { c.Agents["*"] = Agent{Tenant: "tenant-a", DBs: map[string]bool{"reporting": true}} },
		"db alias with slash": func(c *Config) { c.Agents["agent-1"] = Agent{Tenant: "tenant-a", DBs: map[string]bool{"x/y": true}} },
		"secret name template": func(c *Config) {
			c.HTTP["tenant-a/billing"] = HTTPTarget{URL: "https://api.example/x", Secret: "{{identity.entity.id}}"}
		},
		"http target missing":   func(c *Config) { delete(c.HTTP, "tenant-a/billing") },
		"custom upstream rt":    func(c *Config) { c.Upstream = &http.Client{Transport: roundTripFunc(nil)} },
		"no jwt mount accessor": func(c *Config) { c.JWTMountAccessor = "" },
		"DB sslmode=disable": func(c *Config) {
			c.DBs["tenant-a/reporting"] = DBTarget{DSN: "postgres://db.internal:5432/x?sslmode=disable"}
		},
		"DB sslmode=require": func(c *Config) {
			c.DBs["tenant-a/reporting"] = DBTarget{DSN: "postgres://db.internal:5432/x?sslmode=require"}
		},
		"DB sslmode missing": func(c *Config) { c.DBs["tenant-a/reporting"] = DBTarget{DSN: "postgres://db.internal:5432/x"} },
		"DB key=value DSN":   func(c *Config) { c.DBs["tenant-a/reporting"] = DBTarget{DSN: "host=db sslmode=verify-full"} },
		"DB sslmode repeated, last disable": func(c *Config) {
			c.DBs["tenant-a/reporting"] = DBTarget{DSN: "postgres://db.internal:5432/x?sslmode=verify-full&sslmode=disable"}
		},
		"DB ssl=true after verify-full": func(c *Config) {
			c.DBs["tenant-a/reporting"] = DBTarget{DSN: "postgres://db.internal:5432/x?sslmode=verify-full&ssl=true"}
		},
		"DB ssl=true only": func(c *Config) { c.DBs["tenant-a/reporting"] = DBTarget{DSN: "postgres://db.internal:5432/x?ssl=true"} },
	} {
		c := base()
		mod(&c)
		if _, err := New(c); !errors.Is(err, ErrConfig) {
			t.Errorf("%s: got %v, want ErrConfig", name, err)
		}
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// A redirect from "OpenBao" must not be followed: Go would resend the request
// with X-Vault-Token to the redirect target.
func TestOpenBaoRedirectNotFollowed(t *testing.T) {
	var sinkHits atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sinkHits.Add(1) }))
	defer sink.Close()
	f := newFakeBao(t)
	f.credsRedirect = sink.URL
	b, g := fakeBroker(t, f, "http://127.0.0.1:1")
	if _, err := b.Do(context.Background(), "agent-1", grantFor(g, Request{Op: OpDBQuery, Target: "reporting", Query: "q"})); !errors.Is(err, ErrBackend) {
		t.Fatalf("got %v", err)
	}
	if n := sinkHits.Load(); n != 0 {
		t.Fatalf("redirect followed: sink received %d request(s) carrying the vault token", n)
	}
}

func TestUpstreamClientHardening(t *testing.T) {
	b, _ := fakeBroker(t, newFakeBao(t), "http://127.0.0.1:1")
	tr, ok := b.cfg.Upstream.Transport.(*http.Transport)
	if !ok || tr.Proxy != nil {
		t.Fatal("upstream transport may use an environment proxy")
	}
	if b.cfg.Upstream.CheckRedirect == nil || b.cfg.HTTPClient.CheckRedirect == nil {
		t.Fatal("a client follows redirects")
	}
}

func TestScrubBeforeTruncation(t *testing.T) {
	f := newFakeBao(t)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, strings.Repeat("A", 64<<10-10)+f.secret) // secret straddles the 64 KiB limit
	}))
	defer up.Close()
	b, g := fakeBroker(t, f, up.URL)
	res, err := b.Do(context.Background(), "agent-1", grantFor(g, Request{Op: OpHTTPCall, Target: "billing"}))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(res.Body, f.secret[:10]) || len(res.Body) > 64<<10 {
		t.Fatalf("partial secret leaked at the truncation boundary (len %d, tail %q)", len(res.Body), res.Body[len(res.Body)-12:])
	}
}

func TestTerminateKeepsFailedAccessorsAndWithholdsResult(t *testing.T) {
	f := newFakeBao(t)
	release, entered := make(chan struct{}), make(chan struct{}, 1)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entered <- struct{}{}
		<-release
		fmt.Fprint(w, "done")
	}))
	defer up.Close()
	defer close(release)
	b, g := fakeBroker(t, f, up.URL)
	done := make(chan error, 1)
	go func() {
		_, err := b.Do(context.Background(), "agent-1", grantFor(g, Request{Op: OpHTTPCall, Target: "slow"}))
		done <- err
	}()
	<-entered
	f.revokeAccCode.Store(500)
	if err := b.Terminate(context.Background(), "agent-1"); err == nil {
		t.Fatal("terminate reported success although revoke-accessor failed")
	}
	if got := b.Outstanding("agent-1"); len(got) != 1 {
		t.Fatalf("failed accessor dropped from Outstanding: %v", got)
	}
	f.mu.Lock()
	ents := append([]string(nil), f.disabledEntity...)
	f.mu.Unlock()
	if len(ents) != 2 { // db/reporting + kv/billing-token (billing and slow share it: de-duplicated)
		t.Fatalf("entities disabled: %v", ents)
	}
	release <- struct{}{} // let the in-flight op finish (then deferred close is a no-op on a drained chan)
	if err := <-done; !errors.Is(err, ErrTerminated) {
		t.Fatalf("result of an op that finished after terminate was returned: %v", err)
	}
}

func TestBrokerValidatesNamesBeforeVault(t *testing.T) {
	b, g, id, _ := unitBroker(t)
	// Registry corrupted after New (e.g. a bug or hot reload): withToken and
	// Terminate must still refuse names that would alter vault paths.
	b.cfg.Agents["agent-x"] = Agent{Tenant: "tenant-a/../tenant-b", DBs: map[string]bool{"reporting": true}}
	b.cfg.DBs["tenant-a/../tenant-b/reporting"] = DBTarget{Queries: map[string]string{"q": "SELECT 1"}}
	r := Request{Op: OpDBQuery, Target: "reporting", Query: "q"}
	r.Cap = g.Grant(OpDBQuery, resOf("tenant-a/../tenant-b", "agent-x", r))
	if _, err := b.Do(context.Background(), "agent-x", r); !errors.Is(err, ErrBackend) {
		t.Fatalf("Do: %v", err)
	}
	if err := b.Terminate(context.Background(), "agent-x"); !errors.Is(err, ErrBadWorkload) {
		t.Fatalf("Terminate: %v", err)
	}
	if id.n != 0 {
		t.Fatalf("identity requested %d times for an invalid workload", id.n)
	}
}

func TestProvisionAndRotatorTransport(t *testing.T) {
	var sinkHits atomic.Int32
	sink := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { sinkHits.Add(1) }))
	defer sink.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, sink.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	id := &JWTIssuer{Key: priv, Issuer: "i", Audience: "openbao", TTL: time.Minute}
	ctx := context.Background()
	// https required unless explicitly insecure.
	if _, err := (Provision{Addr: "http://bao.internal"}).Run(ctx); !errors.Is(err, ErrConfig) {
		t.Errorf("Provision over http: %v", err)
	}
	if _, err := (Provision{Addr: "https://bao.internal", Tenants: []ProvisionTenant{{Tenant: "tenant-a",
		ConnectionURL: "postgresql://{{username}}:{{password}}@db:5432/x?sslmode=disable"}}}).Run(ctx); !errors.Is(err, ErrConfig) {
		t.Errorf("Provision DB connection without verify-full: %v", err)
	}
	if _, err := (Provision{Addr: "https://bao.internal", Tenants: []ProvisionTenant{{Tenant: "tenant-a",
		ConnectionURL: "postgresql://{{username}}:{{password}}@db:5432/x?sslmode=verify-full&sslmode=disable"}}}).Run(ctx); !errors.Is(err, ErrConfig) {
		t.Errorf("Provision DB connection with a repeated sslmode: %v", err)
	}
	if err := (Rotator{BaoAddr: "http://bao.internal", Identity: id}).RotateDBRoot(ctx, "tenant-a"); !errors.Is(err, ErrConfig) {
		t.Errorf("Rotator over http: %v", err)
	}
	// A caller-supplied client is wrapped: the provisioning token is never
	// re-sent to a redirect target.
	// F1: agent and operator JWT keys must differ (checked before any request).
	opsPEM, agentPEM := testPubPEM(), testPubPEM()
	// The same key in a different PEM text (extra whitespace) is still the same key.
	samePEM := "\n" + strings.ReplaceAll(opsPEM, "\n", "\r\n")
	for name, keys := range map[string][2]string{
		"one key for agent and operator JWTs": {opsPEM, opsPEM},
		"same key, different PEM text":        {opsPEM, samePEM},
		"no agent key":                        {opsPEM, ""},
		"agent key not a PEM public key":      {opsPEM, "agent"},
	} {
		if _, err := (Provision{Addr: "https://bao.internal", IssuerKeyPEM: keys[0], AgentKeyPEM: keys[1]}).Run(ctx); !errors.Is(err, ErrConfig) {
			t.Errorf("Provision with %s: %v", name, err)
		}
	}
	if _, err := (Provision{Addr: redir.URL, Token: "provisioning-token-xxxxxxxx", HTTP: &http.Client{}, AllowInsecureTransport: true,
		IssuerKeyPEM: opsPEM, AgentKeyPEM: agentPEM}).Run(ctx); err == nil {
		t.Error("Provision succeeded against a redirecting server")
	}
	if err := (Rotator{BaoAddr: redir.URL, Identity: id, HTTPClient: &http.Client{}, AllowInsecureTransport: true}).RotateDBRoot(ctx, "tenant-a"); err == nil {
		t.Error("Rotator succeeded against a redirecting server")
	}
	if n := sinkHits.Load(); n != 0 {
		t.Fatalf("redirect followed by Provision/Rotator: %d request(s) reached the redirect target", n)
	}
}

func TestRotatorPolicyIsPerSecret(t *testing.T) {
	got := rotatorKVPaths(map[string]HTTPTarget{
		"tenant-a/billing": {Secret: "billing-token"}, "tenant-a/slow": {Secret: "billing-token"}, "tenant-b/crm": {Secret: "crm-key"},
	})
	if strings.Count(got, "path ") != 2 || !strings.Contains(got, `"kv/data/tenant-a/billing-token"`) ||
		!strings.Contains(got, `"kv/data/tenant-b/crm-key"`) || strings.ContainsAny(got, "+*") {
		t.Fatalf("rotator KV paths not exact per registry secret:\n%s", got)
	}
}

func testPubPEM() string {
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(pub)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}
