//go:build integration

// ADV-6: with BLACKBOX_DPOP=required the Data Pool API accepts only
// DPoP-bound access tokens (cnf.jkt) with a fresh, unreplayed RFC 9449 proof
// of the same key for this exact method and URL. A stolen token alone is useless.
package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/EyalWorkNow/blackbox/services/control/internal/kascap"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

func dpopKey(t *testing.T) jwk.Key {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	j, err := jwk.FromRaw(k)
	if err != nil {
		t.Fatal(err)
	}
	return j
}

func jktOf(k jwk.Key) string {
	p, _ := jwk.PublicKeyOf(k)
	tp, _ := p.Thumbprint(crypto.SHA256)
	return base64.RawURLEncoding.EncodeToString(tp)
}

func dpopProof(t *testing.T, k jwk.Key, method, htu, accessToken string) string {
	t.Helper()
	pub, _ := jwk.PublicKeyOf(k)
	h := jws.NewHeaders()
	_ = h.Set(jws.TypeKey, "dpop+jwt")
	_ = h.Set(jws.JWKKey, pub)
	sum := sha256.Sum256([]byte(accessToken))
	tok, err := jwt.NewBuilder().JwtID(randUUID()).IssuedAt(time.Now()).Claim("htm", method).Claim("htu", htu).
		Claim("ath", base64.RawURLEncoding.EncodeToString(sum[:])).Build()
	if err != nil {
		t.Fatal(err)
	}
	out, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, k, jws.WithProtectedHeaders(h)))
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestPoolDPoPSenderConstrainedTokens(t *testing.T) {
	e := setupE2E(t)
	if e.local == nil {
		t.Fatal("this test mints DPoP-bound tokens with the local issuer")
	}
	e.provision(t, "acme", "acme-admin")
	key, thief := dpopKey(t), dpopKey(t)
	// DPoP not enabled (dev): a key-bound token is still never a bearer token.
	if r := e.do(t, "raw:"+e.local.mint(t, e.local.key, "acme-admin", map[string]any{"typ": "DPoP", "cnf": map[string]any{"jkt": jktOf(key)}}), "GET", "/v1/datasets", nil); r.status != 401 {
		t.Fatalf("bound token accepted as bearer with DPoP disabled: %d", r.status)
	}
	e.svc.DPoP = &pool.DPoP{PublicURL: e.srv.URL, Replay: kascap.NewReplay(), MaxAge: time.Minute, Skew: 5 * time.Second}

	// Keycloak issues DPoP-bound access tokens with typ=DPoP and cnf.jkt.
	bound := e.local.mint(t, e.local.key, "acme-admin", map[string]any{"typ": "DPoP", "cnf": map[string]any{"jkt": jktOf(key)}})
	dpopTypNoCnf := e.local.mint(t, e.local.key, "acme-admin", map[string]any{"typ": "DPoP"})
	unbound := e.local.mint(t, e.local.key, "acme-admin", nil)
	other := e.local.mint(t, e.local.key, "acme-admin", map[string]any{"cnf": map[string]any{"jkt": jktOf(key)}, "jti": "x"})
	url := e.srv.URL + "/v1/datasets"
	send := func(method, path, scheme, tok, proof string) *http.Response {
		req, _ := http.NewRequest(method, e.srv.URL+path, nil)
		if tok != "" {
			req.Header.Set("Authorization", scheme+" "+tok)
		}
		if proof != "" {
			req.Header.Set("DPoP", proof)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res
	}

	good := dpopProof(t, key, "GET", url, bound)
	if r := send("GET", "/v1/datasets", "DPoP", bound, good); r.StatusCode != 200 {
		t.Fatalf("valid DPoP request: %d", r.StatusCode)
	}
	for name, r := range map[string]*http.Response{
		"replayed proof":                    send("GET", "/v1/datasets", "DPoP", bound, good),
		"stolen token, no proof":            send("GET", "/v1/datasets", "DPoP", bound, ""),
		"stolen token as Bearer":            send("GET", "/v1/datasets", "Bearer", bound, ""),
		"stolen token, thief's own key":     send("GET", "/v1/datasets", "DPoP", bound, dpopProof(t, thief, "GET", url, bound)),
		"proof for another URL":             send("GET", "/v1/datasets", "DPoP", bound, dpopProof(t, key, "GET", e.srv.URL+"/v1/rooms", bound)),
		"proof for another method":          send("GET", "/v1/datasets", "DPoP", bound, dpopProof(t, key, "POST", url, bound)),
		"proof bound to another token":      send("GET", "/v1/datasets", "DPoP", bound, dpopProof(t, key, "GET", url, other)),
		"token not bound to any key":        send("GET", "/v1/datasets", "DPoP", unbound, dpopProof(t, key, "GET", url, unbound)),
		"unbound token as Bearer":           send("GET", "/v1/datasets", "Bearer", unbound, ""),
		"typ=DPoP without cnf.jkt":          send("GET", "/v1/datasets", "DPoP", dpopTypNoCnf, dpopProof(t, key, "GET", url, dpopTypNoCnf)),
		"redemption with stolen token only": send("POST", "/v1/invitations/redeem", "DPoP", bound, ""),
	} {
		if r.StatusCode != 401 || (name != "typ=DPoP without cnf.jkt" && !strings.Contains(r.Header.Get("WWW-Authenticate"), "invalid_dpop_proof")) {
			t.Errorf("%s: %d %q, want 401 with the DPoP challenge", name, r.StatusCode, r.Header.Get("WWW-Authenticate"))
		}
	}
	// quota (not a forgery): 429 without the DPoP challenge, and the failed-auth bucket is untouched
	e.svc.DPoP.Replay = kascap.NewReplay()
	e.svc.DPoP.Replay.PerKey = 1
	if r := send("GET", "/v1/me", "DPoP", bound, dpopProof(t, key, "GET", e.srv.URL+"/v1/me", bound)); r.StatusCode != 200 {
		t.Fatalf("first proof in the window: %d", r.StatusCode)
	}
	if r := send("GET", "/v1/me", "DPoP", bound, dpopProof(t, key, "GET", e.srv.URL+"/v1/me", bound)); r.StatusCode != 429 || r.Header.Get("WWW-Authenticate") != "" {
		t.Fatalf("over the per-key quota: %d %q", r.StatusCode, r.Header.Get("WWW-Authenticate"))
	}
	e.svc.DPoP.Replay = kascap.NewReplay()
	// a fresh proof of the right key still works after all of that
	if r := send("GET", "/v1/me", "DPoP", bound, dpopProof(t, key, "GET", e.srv.URL+"/v1/me", bound)); r.StatusCode != 200 {
		t.Fatalf("fresh proof: %d", r.StatusCode)
	}
}
