package main

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/kascap"
)

type fake struct {
	allow   bool
	err     error
	calls   int
	revoked int
	created []string
	who     string // subject the last decision was asked about
}

func (f *fake) Allowed(_ context.Context, _, sub, _, _, _ string) (bool, error) {
	f.calls++
	f.who = sub
	return f.allow, f.err
}
func (f *fake) Classification(context.Context, string, string) (string, error) {
	return "confidential", nil
}
func (f *fake) Revoke(context.Context, string, string) (string, error) {
	f.revoked++
	return "change", nil
}
func (f *fake) CreateGrant(_ context.Context, _, _, _ string, actions []string) (string, error) {
	f.created = append(f.created, actions...)
	return aA, nil
}

const (
	tA    = "a1a1a1a1-0000-4000-8000-00000000000a"
	aA    = "c3c3c3c3-0000-4000-8000-00000000000c"
	idp   = "https://idp.test/realms/bb"
	gwURL = "https://gw.test:18100"
)

func req(path, cn string, dns []string, body string) *http.Request {
	r := httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
	if cn != "" {
		c := &x509.Certificate{Subject: pkix.Name{CommonName: cn}, DNSNames: dns}
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{c}}}
	}
	return r
}

func run(h http.Handler, r *http.Request) (int, string) {
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	b, _ := io.ReadAll(w.Result().Body)
	return w.Code, strings.TrimSpace(string(b))
}

func key() jwk.Key {
	p, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	k, _ := jwk.FromRaw(p)
	_ = k.Set(jwk.AlgorithmKey, jwa.ES256)
	return k
}

func thumb(k jwk.Key) string {
	p, _ := jwk.PublicKeyOf(k)
	tp, _ := p.Thumbprint(crypto.SHA256)
	return base64.RawURLEncoding.EncodeToString(tp)
}

type env struct {
	ca       *kascap.Authority
	idpK, uK jwk.Key
}

func newEnv(t *testing.T) *env {
	e := &env{idpK: key(), uK: key()}
	_ = e.idpK.Set(jwk.KeyIDKey, "idp1")
	pub, _ := jwk.PublicKeyOf(e.idpK)
	set := jwk.NewSet()
	_ = set.AddKey(pub)
	ca, err := kascap.New(kascap.Config{IdPIssuer: idp, IdPAudience: "bb-gateway", Clients: []string{"bb-dev-cli"},
		IdPKeys: func(context.Context) (jwk.Set, error) { return set, nil }, GatewayURL: gwURL, Issuer: "https://control.test",
		Audience: "bb-kas", TTL: time.Minute, ProofMaxAge: time.Minute, Skew: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	e.ca = ca
	return e
}

func (e *env) userToken(sub string) string {
	now := time.Now()
	tok, _ := jwt.NewBuilder().Issuer(idp).Audience([]string{"bb-gateway"}).Subject(sub).IssuedAt(now).Expiration(now.Add(5*time.Minute)).
		Claim("azp", "bb-dev-cli").Claim("cnf", map[string]any{"jkt": thumb(e.uK)}).Build()
	h := jws.NewHeaders()
	_ = h.Set(jws.KeyIDKey, "idp1")
	out, _ := jwt.Sign(tok, jwt.WithKey(jwa.ES256, e.idpK, jws.WithProtectedHeaders(h)))
	return string(out)
}

func (e *env) proof(htu, at string) string {
	pub, _ := jwk.PublicKeyOf(e.uK)
	h := jws.NewHeaders()
	_ = h.Set(jws.TypeKey, "dpop+jwt")
	_ = h.Set(jws.JWKKey, pub)
	sum := sha256.Sum256([]byte(at))
	var id [8]byte
	_, _ = rand.Read(id[:])
	tok, _ := jwt.NewBuilder().JwtID(base64.RawURLEncoding.EncodeToString(id[:])).IssuedAt(time.Now()).Claim("htm", "POST").Claim("htu", htu).
		Claim("ath", base64.RawURLEncoding.EncodeToString(sum[:])).Build()
	out, _ := jwt.Sign(tok, jwt.WithKey(jwa.ES256, e.uK, jws.WithProtectedHeaders(h)))
	return string(out)
}

func (e *env) capBody(sub string) string {
	at := e.userToken(sub)
	b, _ := json.Marshal(map[string]string{"access_token": at, "dpop": e.proof(gwURL+kascap.CapabilityPath+"/"+tA+"/"+aA, at), "tenant": tA, "asset": aA})
	return string(b)
}

func TestHandler(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := newEnv(t)
	gw, adm := []string{GatewayClient}, []string{AdminClient}

	// capability: both the gateway mTLS identity AND the verified user proof are required.
	f := &fake{allow: true}
	h := Handler(f, e.ca, idp, log)
	code, body := run(h, req("/v1/kas/capability", GatewayClient, gw, e.capBody("alice")))
	if code != 200 || !strings.Contains(body, "access_token") || f.who != "alice" {
		t.Fatalf("control: capability: %d %s who=%q", code, body, f.who)
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	for name, r := range map[string]*http.Request{
		"admin cert":     req("/v1/kas/capability", AdminClient, adm, e.capBody("alice")),
		"no cert":        req("/v1/kas/capability", "", nil, e.capBody("alice")),
		"CN without SAN": req("/v1/kas/capability", GatewayClient, []string{"x"}, e.capBody("alice")),
	} {
		f.calls = 0
		if code, body := run(h, r); code != 403 || f.calls != 0 {
			t.Errorf("capability with %s: %d %s calls=%d", name, code, body, f.calls)
		}
	}
	if code, _ := run(Handler(&fake{}, e.ca, idp, log), req("/v1/kas/capability", GatewayClient, gw, e.capBody("bob"))); code != 403 {
		t.Errorf("capability on deny: %d", code)
	}
	if code, _ := run(Handler(&fake{allow: true, err: db.ErrAuthzPending}, e.ca, idp, log), req("/v1/kas/capability", GatewayClient, gw, e.capBody("alice"))); code != 503 {
		t.Errorf("capability pending: %d", code)
	}

	// a denied request does not consume its proof; the same proof is accepted once allowed, then never again.
	same := e.capBody("carol")
	if code, _ := run(Handler(&fake{}, e.ca, idp, log), req("/v1/kas/capability", GatewayClient, gw, same)); code != 403 {
		t.Fatalf("deny: %d", code)
	}
	if code, body := run(Handler(&fake{allow: true}, e.ca, idp, log), req("/v1/kas/capability", GatewayClient, gw, same)); code != 200 {
		t.Errorf("proof recorded before the grant decision: %d %s", code, body)
	}
	if code, _ := run(Handler(&fake{allow: true}, e.ca, idp, log), req("/v1/kas/capability", GatewayClient, gw, same)); code != 401 {
		t.Errorf("replay after a successful capability: %d", code)
	}

	// recheck: identity only from a capability this process signed.
	rc := func(c string) string { b, _ := json.Marshal(map[string]string{"capability": c}); return string(b) }
	f = &fake{allow: true}
	h = Handler(f, e.ca, idp, log)
	if code, body := run(h, req("/v1/kas/recheck", GatewayClient, gw, rc(out.AccessToken))); code != 200 || body != `{"allow":true}` || f.who != "alice" {
		t.Errorf("control: recheck: %d %s who=%q", code, body, f.who)
	}
	other := newEnv(t)
	forged, _, _ := other.ca.MintKAS(&kascap.User{Subject: "mallory", JKT: "k"}, tA, aA, "confidential")
	f.calls = 0
	if code, _ := run(h, req("/v1/kas/recheck", GatewayClient, gw, rc(forged))); code != 401 || f.calls != 0 {
		t.Errorf("recheck with a foreign-signed capability: %d calls=%d", code, f.calls)
	}
	if code, _ := run(h, req("/v1/kas/recheck", GatewayClient, gw, rc(e.userToken("alice")))); code != 401 {
		t.Errorf("recheck with an IdP token: %d", code)
	}
	if code, _ := run(h, req("/v1/kas/recheck", AdminClient, adm, rc(out.AccessToken))); code != 403 {
		t.Errorf("recheck with admin cert: %d", code)
	}
	// the gateway-asserted decision endpoint no longer exists.
	old := `{"issuer":"` + idp + `","subject":"alice","tenant":"` + tA + `","asset":"` + aA + `","action":"view"}`
	if code, _ := run(h, req("/v1/kas/decision", GatewayClient, gw, old)); code != 404 {
		t.Errorf("/v1/kas/decision still served: %d", code)
	}
	// revoke: admin only.
	if code, _ := run(h, req("/v1/admin/grants/revoke", GatewayClient, gw, `{"tenant":"`+tA+`","grant":"`+aA+`"}`)); code != 403 {
		t.Errorf("gateway cert on revoke: %d", code)
	}
	f = &fake{}
	code, body = run(Handler(f, e.ca, idp, log), req("/v1/admin/grants/revoke", AdminClient, adm, `{"tenant":"`+tA+`","grant":"`+aA+`"}`))
	if code != 200 || !strings.Contains(body, "change") || f.revoked != 1 {
		t.Errorf("admin revoke: %d %s revoked=%d", code, body, f.revoked)
	}
	// grant create: admin only, validated, through the Decider (ledgered in the DB implementation).
	g := func(actions string) string {
		return `{"tenant":"` + tA + `","asset":"` + aA + `","membership":"` + aA + `","actions":` + actions + `}`
	}
	f = &fake{}
	h = Handler(f, e.ca, idp, log)
	if code, _ := run(h, req("/v1/admin/grants/create", GatewayClient, gw, g(`["view"]`))); code != 403 || len(f.created) != 0 {
		t.Errorf("gateway cert on grant create: %d created=%v", code, f.created)
	}
	for _, bad := range []string{`[]`, `["view","view"]`, `["root"]`, `["view","metadata","download","share","write","view"]`} {
		if code, _ := run(h, req("/v1/admin/grants/create", AdminClient, adm, g(bad))); code != 400 {
			t.Errorf("grant create with actions %s: %d", bad, code)
		}
	}
	if code, _ := run(h, req("/v1/admin/grants/create", AdminClient, adm, `{"tenant":"x","asset":"`+aA+`","membership":"`+aA+`","actions":["view"]}`)); code != 400 {
		t.Errorf("grant create with a bad tenant: %d", code)
	}
	code, body = run(h, req("/v1/admin/grants/create", AdminClient, adm, g(`["view"]`)))
	if code != 200 || !strings.Contains(body, aA) || strings.Join(f.created, ",") != "view" {
		t.Errorf("admin grant create: %d %s created=%v", code, body, f.created)
	}
}

func TestParseClients(t *testing.T) {
	if got, err := parseClients(" bb-dev-cli , bb-desktop"); err != nil || len(got) != 2 || got[0] != "bb-dev-cli" || got[1] != "bb-desktop" {
		t.Errorf("trim: %q %v", got, err)
	}
	for _, bad := range []string{"", "a,,b", "a,", ",a", " , "} {
		if got, err := parseClients(bad); err == nil {
			t.Errorf("%q accepted as %q", bad, got)
		}
	}
}

// The decision service never creates subjects (F-B-6): only the dev bootstrap may call resolve_subject.
func TestNoSubjectCreationOutsideBootstrap(t *testing.T) {
	b, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "resolve_subject(") {
		t.Error("main.go calls bb.resolve_subject")
	}
}
