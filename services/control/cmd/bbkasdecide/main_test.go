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
	allow    bool
	err      error
	calls    int
	revoked  int
	who      string // subject the last decision was asked about
	device   string // device state; "" = approved
	jkt      string // key the last device check was asked about
	reason   string // DenyReason answer; "" = ACCESS_DENIED
	enrolls  [][]byte
	devSet   string
	admin    string // Admin() answer: administrator membership ("" = not an admin)
	approver string
	after    string
	limit    int
}

func (f *fake) DenyReason(context.Context, string, string, string, string) string {
	if f.reason == "" {
		return "ACCESS_DENIED"
	}
	return f.reason
}
func (f *fake) Device(_ context.Context, _, _, _, jkt string) (string, error) {
	f.jkt = jkt
	if f.device == "" {
		return db.DeviceApproved, nil
	}
	return f.device, nil
}
func (f *fake) Enroll(_ context.Context, _, _, _ string, pub []byte) (string, string, error) {
	f.enrolls = append(f.enrolls, pub)
	return "d4d4d4d4-0000-4000-8000-00000000000d", "pending", nil
}
func (f *fake) Admin(context.Context, string, string, string) (string, error) { return f.admin, nil }
func (f *fake) ListDevices(_ context.Context, _, after string, limit int) ([]db.DeviceInfo, error) {
	f.after, f.limit = after, limit
	return []db.DeviceInfo{{ID: aA, KeyID: "k", State: db.DevicePending}}, nil
}
func (f *fake) SetDevice(_ context.Context, _, _, state, approver string) (string, error) {
	f.devSet, f.approver = state, approver
	return "change", nil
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

func (e *env) proof(htu, at string) string { return e.proofM("POST", htu, at) }

func (e *env) proofM(htm, htu, at string) string {
	pub, _ := jwk.PublicKeyOf(e.uK)
	h := jws.NewHeaders()
	_ = h.Set(jws.TypeKey, "dpop+jwt")
	_ = h.Set(jws.JWKKey, pub)
	sum := sha256.Sum256([]byte(at))
	var id [8]byte
	_, _ = rand.Read(id[:])
	tok, _ := jwt.NewBuilder().JwtID(base64.RawURLEncoding.EncodeToString(id[:])).IssuedAt(time.Now()).Claim("htm", htm).Claim("htu", htu).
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

func TestDeviceBinding(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := newEnv(t)
	gw, adm := []string{GatewayClient}, []string{AdminClient}

	for _, c := range []struct {
		state, want string
		code        int
	}{
		{db.DeviceApproved, "access_token", 200},
		{db.DeviceUnknown, "DEVICE_NOT_ENROLLED", 403},
		{db.DevicePending, "DEVICE_UNAPPROVED", 403},
		{db.DeviceSuspended, "DEVICE_UNAPPROVED", 403},
		{db.DeviceRevoked, "DEVICE_REVOKED", 403},
		{noMembership, `"reason":"ACCESS_DENIED"`, 403}, // not a member: no device information
	} {
		f := &fake{allow: true, device: c.state}
		code, body := run(Handler(f, e.ca, idp, log), req("/v1/kas/capability", GatewayClient, gw, e.capBody("alice")))
		if code != c.code || !strings.Contains(body, c.want) || f.jkt != thumb(e.uK) {
			t.Errorf("device %s: %d %s (asked about %q)", c.state, code, body, f.jkt)
		}
	}
	// Dev-only opt-out mints without consulting devices.
	f := &fake{allow: true, device: db.DeviceRevoked}
	if code, _ := run(HandlerWith(f, e.ca, idp, log, Options{DeviceBindingDisabled: true}), req("/v1/kas/capability", GatewayClient, gw, e.capBody("alice"))); code != 200 || f.jkt != "" {
		t.Errorf("binding disabled: %d jkt=%q", code, f.jkt)
	}
	// Denial reasons for the user's message.
	if code, body := run(Handler(&fake{reason: "ACCESS_REVOKED"}, e.ca, idp, log), req("/v1/kas/capability", GatewayClient, gw, e.capBody("alice"))); code != 403 || !strings.Contains(body, "ACCESS_REVOKED") {
		t.Errorf("revoked grant: %d %s", code, body)
	}

	// Recheck: a device revoked inside the capability lifetime denies.
	f = &fake{allow: true}
	_, body := run(Handler(f, e.ca, idp, log), req("/v1/kas/capability", GatewayClient, gw, e.capBody("alice")))
	var out struct {
		AccessToken string `json:"access_token"`
	}
	_ = json.Unmarshal([]byte(body), &out)
	rc, _ := json.Marshal(map[string]string{"capability": out.AccessToken})
	f.device = db.DeviceRevoked
	if code, body := run(Handler(f, e.ca, idp, log), req("/v1/kas/recheck", GatewayClient, gw, string(rc))); code != 200 || body != `{"allow":false}` || f.jkt != thumb(e.uK) {
		t.Errorf("recheck after device revocation: %d %s jkt=%q", code, body, f.jkt)
	}

	// Enrollment: only the proof key, public only, gateway identity only.
	pub, _ := jwk.PublicKeyOf(e.uK)
	pubRaw, _ := json.Marshal(pub)
	enroll := func(jwkRaw []byte) string {
		at := e.userToken("alice")
		b, _ := json.Marshal(map[string]any{"access_token": at, "dpop": e.proof(gwURL+kascap.DeviceEnrollPath+"/"+tA, at), "tenant": tA, "public_jwk": json.RawMessage(jwkRaw)})
		return string(b)
	}
	f = &fake{}
	code, body := run(Handler(f, e.ca, idp, log), req("/v1/devices/enroll", GatewayClient, gw, enroll(pubRaw)))
	if code != 200 || !strings.Contains(body, `"state":"pending"`) || len(f.enrolls) != 1 || db.KeyThumbprint(f.enrolls[0]) != thumb(e.uK) {
		t.Fatalf("enroll: %d %s", code, body)
	}
	other, _ := jwk.PublicKeyOf(key())
	otherRaw, _ := json.Marshal(other)
	privRaw, _ := json.Marshal(e.uK)
	for name, r := range map[string]*http.Request{
		"another key":  req("/v1/devices/enroll", GatewayClient, gw, enroll(otherRaw)),
		"private key":  req("/v1/devices/enroll", GatewayClient, gw, enroll(privRaw)),
		"admin cert":   req("/v1/devices/enroll", AdminClient, adm, enroll(pubRaw)),
		"no cert":      req("/v1/devices/enroll", "", nil, enroll(pubRaw)),
		"not json key": req("/v1/devices/enroll", GatewayClient, gw, enroll([]byte(`"x"`))),
	} {
		f.enrolls = nil
		if code, body := run(Handler(f, e.ca, idp, log), r); code == 200 || len(f.enrolls) != 0 {
			t.Errorf("enroll with %s: %d %s", name, code, body)
		}
	}

	// Admin state change: admin mTLS identity AND an administrator's own token + proof whose
	// htu names exactly this tenant, device and target state.
	const adminMem = "e5e5e5e5-0000-4000-8000-00000000000e"
	const dB = "d4d4d4d4-0000-4000-8000-00000000000d"
	statePath := func(tenant, device, state string) string {
		return "/v1/admin/devices/" + tenant + "/" + device + "/state/" + state
	}
	stateHTU := func(tenant, device, state string) string {
		return gwURL + kascap.AdminDevicesPath + "/" + tenant + "/" + device + "/state/" + state
	}
	mkBody := func(sub, htu string) string {
		at := e.userToken(sub)
		b, _ := json.Marshal(map[string]string{"access_token": at, "dpop": e.proof(htu, at)})
		return string(b)
	}
	for name, c := range map[string]struct {
		cn, path, body string
		admin          string
		want           int
	}{
		"gateway cert":                         {GatewayClient, statePath(tA, aA, "revoked"), mkBody("dave", stateHTU(tA, aA, "revoked")), adminMem, 403},
		"not a tenant admin":                   {AdminClient, statePath(tA, aA, "revoked"), mkBody("mallory", stateHTU(tA, aA, "revoked")), "", 403},
		"proof for device X used for device Y": {AdminClient, statePath(tA, dB, "revoked"), mkBody("dave", stateHTU(tA, aA, "revoked")), adminMem, 401},
		"proof for another tenant":             {AdminClient, statePath(tA, aA, "revoked"), mkBody("dave", stateHTU(aA, aA, "revoked")), adminMem, 401},
		"proof for another target state":       {AdminClient, statePath(tA, aA, "approved"), mkBody("dave", stateHTU(tA, aA, "revoked")), adminMem, 401},
		"proof for the listing URL":            {AdminClient, statePath(tA, aA, "revoked"), mkBody("dave", gwURL+kascap.AdminDevicesPath+"/"+tA), adminMem, 401},
		"no user token":                        {AdminClient, statePath(tA, aA, "revoked"), `{}`, adminMem, 400},
		"state pending":                        {AdminClient, statePath(tA, aA, "pending"), mkBody("dave", stateHTU(tA, aA, "pending")), adminMem, 400},
		"device not a uuid":                    {AdminClient, statePath(tA, "x", "revoked"), mkBody("dave", stateHTU(tA, "x", "revoked")), adminMem, 400},
	} {
		f := &fake{admin: c.admin}
		if code, b := run(Handler(f, e.ca, idp, log), req(c.path, c.cn, []string{c.cn}, c.body)); code != c.want || f.devSet != "" {
			t.Errorf("%s: %d %s set=%q", name, code, b, f.devSet)
		}
	}
	f = &fake{admin: adminMem}
	h := Handler(f, e.ca, idp, log)
	same := mkBody("dave", stateHTU(tA, aA, "approved"))
	if code, b := run(h, req(statePath(tA, aA, "approved"), AdminClient, adm, same)); code != 200 || f.devSet != "approved" || f.approver != adminMem {
		t.Errorf("admin approve: %d %s %q by %q", code, b, f.devSet, f.approver)
	}
	f.devSet = ""
	if code, _ := run(h, req(statePath(tA, aA, "approved"), AdminClient, adm, same)); code != 401 || f.devSet != "" {
		t.Errorf("replayed admin request: %d", code)
	}
	// Listing: GET with the proof over GET {gateway}/bb/v1/admin/devices/{tenant}; paged.
	list := func(htm, htuTenant, query string) *http.Request {
		at := e.userToken("dave")
		r := httptest.NewRequest(http.MethodGet, "/v1/admin/devices/"+tA+query, nil)
		c := &x509.Certificate{Subject: pkix.Name{CommonName: AdminClient}, DNSNames: adm}
		r.TLS = &tls.ConnectionState{VerifiedChains: [][]*x509.Certificate{{c}}}
		r.Header.Set("Authorization", "DPoP "+at)
		r.Header.Set("DPoP", e.proofM(htm, gwURL+kascap.AdminDevicesPath+"/"+htuTenant, at))
		return r
	}
	if code, b := run(h, list("GET", tA, "?after="+dB+"&limit=1")); code != 200 || !strings.Contains(b, `"key_thumbprint":"k"`) ||
		!strings.Contains(b, `"next_after":"`+aA+`"`) || f.after != dB || f.limit != 1 {
		t.Errorf("list: %d %s after=%q limit=%d", code, b, f.after, f.limit)
	}
	for name, r := range map[string]*http.Request{
		"POST proof":               list("POST", tA, ""),
		"proof for another tenant": list("GET", aA, ""),
	} {
		if code, _ := run(h, r); code != 401 {
			t.Errorf("list with %s: %d", name, code)
		}
	}
	for _, q := range []string{"?limit=0", "?limit=201", "?after=x"} {
		if code, _ := run(h, list("GET", tA, q)); code != 400 {
			t.Errorf("list %s: %d", q, code)
		}
	}
	if code, _ := run(Handler(&fake{}, e.ca, idp, log), list("GET", tA, "")); code != 403 {
		t.Errorf("list by a non-admin: %d", code)
	}
}

// Enrollment proofs are single use: a replayed enrollment is refused.
func TestEnrollmentReplay(t *testing.T) {
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	e := newEnv(t)
	pub, _ := jwk.PublicKeyOf(e.uK)
	raw, _ := json.Marshal(pub)
	at := e.userToken("alice")
	b, _ := json.Marshal(map[string]any{"access_token": at, "dpop": e.proof(gwURL+kascap.DeviceEnrollPath+"/"+tA, at), "tenant": tA, "public_jwk": json.RawMessage(raw)})
	f := &fake{}
	h := Handler(f, e.ca, idp, log)
	if code, body := run(h, req("/v1/devices/enroll", GatewayClient, []string{GatewayClient}, string(b))); code != 200 {
		t.Fatalf("first: %d %s", code, body)
	}
	if code, _ := run(h, req("/v1/devices/enroll", GatewayClient, []string{GatewayClient}, string(b))); code != 401 || len(f.enrolls) != 1 {
		t.Fatalf("replay: %d enrolls=%d", code, len(f.enrolls))
	}
}

func TestDeviceBindingConfig(t *testing.T) {
	for _, env := range []string{"dev", "test", "prod"} {
		if o, err := deviceBinding("required", env); err != nil || o.DeviceBindingDisabled {
			t.Errorf("required in %s", env)
		}
		for _, v := range []string{"", "off", "false", "disabled", "REQUIRED"} {
			if _, err := deviceBinding(v, env); err == nil {
				t.Errorf("%q accepted in %s", v, env)
			}
		}
	}
	// Only exactly dev/test is non-production; everything else is prod and refuses the hatch.
	for _, raw := range []string{"dev", "test"} {
		if o, err := deviceBinding("disabled-dev-only", deployEnv(raw)); err != nil || !o.DeviceBindingDisabled {
			t.Errorf("disabled-dev-only with BBKD_ENV=%q", raw)
		}
	}
	for _, raw := range []string{"", "prod", "production", "PROD", "Dev", "DEV", "development", "dev ", " test", "testing"} {
		if got := deployEnv(raw); got != "prod" {
			t.Errorf("BBKD_ENV=%q -> %q, want prod", raw, got)
		}
		if _, err := deviceBinding("disabled-dev-only", deployEnv(raw)); err == nil {
			t.Errorf("disabled-dev-only accepted with BBKD_ENV=%q", raw)
		}
	}
}

// OPS: outside BBKD_ENV=dev|test every *_DSN read through need() must verify the server (pgtls).
func TestNeedRequiresVerifiedTLSOutsideDev(t *testing.T) {
	t.Setenv("BBKD_TEST_DSN", "postgres://u@db.example/x?sslmode=verify-full&sslmode=disable")
	t.Setenv("BBKD_ENV", "")
	if _, err := need("BBKD_TEST_DSN"); err == nil {
		t.Fatal("ambiguous sslmode accepted in production")
	}
	t.Setenv("BBKD_TEST_DSN", "postgres://u@db.example/x?sslmode=require")
	if _, err := need("BBKD_TEST_DSN"); err == nil {
		t.Fatal("sslmode=require accepted in production")
	}
	t.Setenv("BBKD_TEST_DSN", "postgres://u@db.example/x?sslmode=verify-full")
	if _, err := need("BBKD_TEST_DSN"); err != nil {
		t.Fatalf("verify-full refused: %v", err)
	}
	t.Setenv("BBKD_ENV", "dev")
	t.Setenv("BBKD_TEST_DSN", "postgres://u@127.0.0.1/x?sslmode=disable")
	if _, err := need("BBKD_TEST_DSN"); err != nil {
		t.Fatalf("dev plaintext refused: %v", err)
	}
}
