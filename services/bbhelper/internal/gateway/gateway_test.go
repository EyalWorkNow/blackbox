package gateway

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/audit"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/tokens"
)

const (
	pub    = "https://gw.test"
	tenant = "a1a1a1a1-0000-4000-8000-00000000000a"
	asset  = "c3c3c3c3-0000-4000-8000-00000000000c"
	asset2 = "d4d4d4d4-0000-4000-8000-00000000000d"
)

type sink struct {
	mu sync.Mutex
	ev []audit.Event
}

func (s *sink) Emit(e audit.Event) error {
	s.mu.Lock()
	s.ev = append(s.ev, e)
	s.mu.Unlock()
	return nil
}

type ctl struct {
	allow    bool
	calls    int
	forwards int
	lastCap  string
	lastPath string
	lastIn   any
}

func (c *ctl) Allowed(_ context.Context, capability string) (bool, error) {
	c.calls++
	c.lastCap = capability
	return c.allow, nil
}
func (c *ctl) Forward(_ context.Context, path string, in any) (int, []byte, error) {
	c.forwards++
	c.lastPath, c.lastIn = path, in
	return 200, []byte(`{"access_token":"x"}`), nil
}

// issuer is a test token issuer with a JWKS endpoint.
type issuer struct {
	url string
	key jwk.Key
}

func newIssuer(t *testing.T) *issuer {
	k, _ := dpop.NewKey()
	_ = k.Set(jwk.KeyIDKey, "k1")
	p, _ := jwk.PublicKeyOf(k)
	set := jwk.NewSet()
	_ = set.AddKey(p)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _ = json.NewEncoder(w).Encode(set) }))
	t.Cleanup(srv.Close)
	return &issuer{url: srv.URL, key: k}
}

func (i *issuer) mint(aud, jkt string, claims map[string]any) string {
	now := time.Now()
	b := jwt.NewBuilder().Issuer(i.url).Audience([]string{aud}).Subject("alice").IssuedAt(now).Expiration(now.Add(time.Minute)).
		Claim("cnf", map[string]any{"jkt": jkt})
	for k, v := range claims {
		b = b.Claim(k, v)
	}
	tok, _ := b.Build()
	h := jws.NewHeaders()
	_ = h.Set(jws.KeyIDKey, "k1")
	out, _ := jwt.Sign(tok, jwt.WithKey(jwa.ES256, i.key, jws.WithProtectedHeaders(h)))
	return string(out)
}

type fixture struct {
	g        *Gateway
	idp, cap *issuer
	c        *ctl
	upstream *int
	user     jwk.Key
	jkt      string
}

func newFixture(t *testing.T) *fixture {
	f := &fixture{idp: newIssuer(t), cap: newIssuer(t), c: &ctl{allow: true}, upstream: new(int)}
	f.user, _ = dpop.NewKey()
	f.jkt, _ = dpop.Thumbprint(f.user)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*f.upstream++
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{}`))
	}))
	t.Cleanup(up.Close)
	ctx := context.Background()
	users, _ := tokens.NewValidator(ctx, f.idp.url, "bb-gateway", f.idp.url)
	caps, _ := tokens.NewValidator(ctx, f.cap.url, "bb-kas", f.cap.url)
	u, _ := url.Parse(up.URL)
	g, err := New(Config{PublicURL: pub, Upstream: u, Users: users, Caps: caps, Decider: f.c, Control: f.c, Sink: &sink{},
		Log: slog.New(slog.NewTextHandler(io.Discard, nil))})
	if err != nil {
		t.Fatal(err)
	}
	f.g = g
	return f
}

func (f *fixture) do(method, path, tok string, body string) int {
	r := httptest.NewRequest(method, pub+path, strings.NewReader(body))
	if tok != "" {
		p, _ := dpop.Proof(f.user, method, pub+path, tok)
		r.Header.Set("Authorization", "DPoP "+tok)
		r.Header.Set("DPoP", p)
	}
	r.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	f.g.ServeHTTP(w, r)
	return w.Code
}

func policy(a string) string {
	b, _ := json.Marshal(map[string]any{"uuid": "p1", "body": map[string]any{"dissem": []string{}, "dataAttributes": []map[string]string{
		{"attribute": profile.TenantFQN(tenant)}, {"attribute": profile.AssetFQN(a)}, {"attribute": profile.ClassificationFQN("confidential")}}}})
	return base64.StdEncoding.EncodeToString(b)
}

func (f *fixture) rewrapBody(a string) string {
	ur := &kaspb.UnsignedRewrapRequest{ClientPublicKey: "pem", Requests: []*kaspb.UnsignedRewrapRequest_WithPolicyRequest{{
		Policy:           &kaspb.UnsignedRewrapRequest_WithPolicy{Id: "policy-0", Body: policy(a)},
		KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{{KeyAccessObjectId: "kao-0", KeyAccessObject: &kaspb.KeyAccess{}}},
	}}}
	rb, _ := protojson.Marshal(ur)
	now := time.Now()
	st, _ := jwt.NewBuilder().Claim("requestBody", string(rb)).IssuedAt(now).Expiration(now.Add(time.Minute)).Build()
	srt, _ := jwt.Sign(st, jwt.WithKey(jwa.ES256, f.user))
	b, _ := protojson.Marshal(&kaspb.RewrapRequest{SignedRequestToken: string(srt)})
	return string(b)
}

func TestRewrap(t *testing.T) {
	f := newFixture(t)
	capTok := f.cap.mint("bb-kas", f.jkt, map[string]any{"bb_tenant": tenant, "bb_asset": asset})
	if code := f.do(http.MethodPost, rewrapPath, capTok, f.rewrapBody(asset)); code != 200 || *f.upstream != 1 || f.c.lastCap != capTok {
		t.Fatalf("control: valid capability rewrap: %d upstream=%d recheck-cap-forwarded=%v", code, *f.upstream, f.c.lastCap == capTok)
	}
	cases := map[string]struct {
		tok, body string
		code      int
	}{
		"IdP token instead of capability": {f.idp.mint("bb-gateway", f.jkt, nil), f.rewrapBody(asset), 401},
		"capability for another asset":    {capTok, f.rewrapBody(asset2), 403},
		"capability from another issuer":  {f.idp.mint("bb-kas", f.jkt, map[string]any{"bb_tenant": tenant, "bb_asset": asset}), f.rewrapBody(asset), 401},
		"no token":                        {"", f.rewrapBody(asset), 401},
	}
	for name, c := range cases {
		before := *f.upstream
		if code := f.do(http.MethodPost, rewrapPath, c.tok, c.body); code != c.code || *f.upstream != before {
			t.Errorf("%s: %d (want %d) upstream called=%v", name, code, c.code, *f.upstream != before)
		}
	}
	f.c.allow = false
	before := *f.upstream
	if code := f.do(http.MethodPost, rewrapPath, capTok, f.rewrapBody(asset)); code != 403 || *f.upstream != before {
		t.Errorf("recheck deny: %d upstream called=%v", code, *f.upstream != before)
	}
}

func TestPolicyAPIAdminOnly(t *testing.T) {
	f := newFixture(t)
	const p = "/policy.attributes.AttributesService/ListAttributes"
	userCap := f.cap.mint("bb-kas", f.jkt, map[string]any{"bb_tenant": tenant, "bb_asset": asset})
	for name, tok := range map[string]string{"end-user capability": userCap, "IdP token": f.idp.mint("bb-gateway", f.jkt, nil), "none": ""} {
		if code := f.do(http.MethodPost, p, tok, "{}"); code != 403 || *f.upstream != 0 {
			t.Errorf("%s on policy API: %d upstream=%d", name, code, *f.upstream)
		}
	}
	adm := f.cap.mint("bb-kas", f.jkt, map[string]any{"realm_access": map[string]any{"roles": []string{"opentdf-admin"}}})
	if code := f.do(http.MethodPost, p, adm, "{}"); code != 200 || *f.upstream != 1 {
		t.Errorf("control: admin token on policy API: %d upstream=%d", code, *f.upstream)
	}
}

func TestCapabilityRelay(t *testing.T) {
	f := newFixture(t)
	if code := f.do(http.MethodPost, capPrefix+tenant+"/not-a-uuid", f.idp.mint("bb-gateway", f.jkt, nil), ""); code != 400 || f.c.forwards != 0 {
		t.Errorf("bad asset: %d forwards=%d", code, f.c.forwards)
	}
	if code := f.do(http.MethodPost, capPrefix+tenant+"/"+asset, "", ""); code != 401 || f.c.forwards != 0 {
		t.Errorf("no token: %d forwards=%d", code, f.c.forwards)
	}
	if code := f.do(http.MethodPost, capPrefix+tenant+"/"+asset, f.idp.mint("bb-gateway", f.jkt, nil), ""); code != 200 || f.c.forwards != 1 {
		t.Errorf("control: relay: %d forwards=%d", code, f.c.forwards)
	}
}

func TestDeviceEnrollRelay(t *testing.T) {
	f := newFixture(t)
	tok := f.idp.mint("bb-gateway", f.jkt, nil)
	jwkBody := `{"public_jwk":{"kty":"EC","crv":"P-256","x":"a","y":"b"}}`
	if code := f.do(http.MethodPost, enrollPrefix+"not-a-uuid", tok, jwkBody); code != 400 || f.c.forwards != 0 {
		t.Errorf("bad tenant: %d", code)
	}
	if code := f.do(http.MethodPost, enrollPrefix+tenant, tok, `{"public_jwk":{},"extra":1}`); code != 400 || f.c.forwards != 0 {
		t.Errorf("unknown field: %d", code)
	}
	if code := f.do(http.MethodPost, enrollPrefix+tenant, "", jwkBody); code != 401 || f.c.forwards != 0 {
		t.Errorf("no token: %d", code)
	}
	if code := f.do(http.MethodPost, enrollPrefix+tenant, tok, jwkBody); code != 200 || f.c.forwards != 1 || f.c.lastPath != "/v1/devices/enroll" {
		t.Fatalf("relay: %d forwards=%d path=%s", code, f.c.forwards, f.c.lastPath)
	}
	in := f.c.lastIn.(map[string]any)
	if in["tenant"] != tenant || in["public_jwk"] == nil || in["access_token"] != tok || in["dpop"] == "" {
		t.Errorf("relayed body: %v", in)
	}
	if controlReason([]byte(`{"reason":"DEVICE_REVOKED"}`), "X") != "DEVICE_REVOKED" || controlReason([]byte(`{"reason":"<x>"}`), "X") != "X" {
		t.Error("controlReason")
	}
}
