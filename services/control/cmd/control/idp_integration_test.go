//go:build integration

package main

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"regexp"
	"strings"
	"testing"
	"time"

	jose "github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"
)

// testIdP issues access tokens for named test users. Two implementations:
//   - localIdP: an in-process OIDC issuer (discovery + JWKS + RS256) so CI runs
//     the real go-oidc verification path without external services;
//   - keycloakIdP: the real Keycloak of infra/dev/datapool, logging in through
//     the Authorization Code + PKCE flow of the public bb-portal client.
type testIdP interface {
	Issuer() string
	Token(t *testing.T, user string) string
	Name() string
}

type user struct{ sub, email string }

// ---- local issuer -----------------------------------------------------------

type localIdP struct {
	srv   *httptest.Server
	key   *rsa.PrivateKey
	users map[string]user
}

func newLocalIdP(t *testing.T, users map[string]string) *localIdP {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	l := &localIdP{key: k, users: map[string]user{}}
	for name, email := range users {
		l.users[name] = user{sub: randUUID(), email: email}
	}
	mux := http.NewServeMux()
	l.srv = httptest.NewServer(mux)
	t.Cleanup(l.srv.Close)
	mux.HandleFunc("GET /.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": l.srv.URL, "jwks_uri": l.srv.URL + "/jwks",
			"authorization_endpoint": l.srv.URL + "/auth", "token_endpoint": l.srv.URL + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"}})
	})
	mux.HandleFunc("GET /jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &k.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	return l
}

func (l *localIdP) Issuer() string { return l.srv.URL }
func (l *localIdP) Name() string   { return "local in-process OIDC issuer" }

// mint signs a token; override changes/removes claims (nil value = delete).
func (l *localIdP) mint(t *testing.T, key *rsa.PrivateKey, name string, override map[string]any) string {
	t.Helper()
	u, ok := l.users[name]
	if !ok {
		t.Fatalf("unknown user %s", name)
	}
	now := time.Now()
	c := map[string]any{"iss": l.srv.URL, "sub": u.sub, "aud": []string{"bb-control", "account"}, "azp": "bb-portal",
		"typ": "Bearer", "exp": now.Add(5 * time.Minute).Unix(), "iat": now.Unix(), "email": u.email, "email_verified": true}
	for k, v := range override {
		if v == nil {
			delete(c, k)
		} else {
			c[k] = v
		}
	}
	sig, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	s, err := jwt.Signed(sig).Claims(c).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func (l *localIdP) Token(t *testing.T, name string) string { return l.mint(t, l.key, name, nil) }

// ---- real Keycloak ------------------------------------------------------------

type keycloakIdP struct {
	issuer    string
	passwords map[string]string
	cache     map[string]string
}

// newKeycloakIdP reads BLACKBOX_TEST_KEYCLOAK_ISSUER and the DEV-ONLY generated
// passwords file BLACKBOX_TEST_KEYCLOAK_USERS_FILE (infra/dev/datapool/secrets/users.env).
func newKeycloakIdP(t *testing.T, issuer string) *keycloakIdP {
	t.Helper()
	b, err := os.ReadFile(os.Getenv("BLACKBOX_TEST_KEYCLOAK_USERS_FILE"))
	if err != nil {
		t.Fatalf("BLACKBOX_TEST_KEYCLOAK_USERS_FILE: %v", err)
	}
	env := map[string]string{}
	for _, line := range strings.Split(string(b), "\n") {
		if k, v, ok := strings.Cut(strings.TrimSpace(line), "="); ok {
			env[k] = v
		}
	}
	pw := map[string]string{}
	for _, u := range []string{"acme-admin", "acme-analyst", "globex-admin", "investor-one", "investor-two", "outsider"} {
		k := strings.ToUpper(strings.ReplaceAll(u, "-", "_")) + "_PASSWORD"
		if env[k] == "" {
			t.Fatalf("%s missing in users file (re-run gen-secrets.sh and kc-setup.sh)", k)
		}
		pw[u] = env[k]
	}
	return &keycloakIdP{issuer: issuer, passwords: pw, cache: map[string]string{}}
}

func (k *keycloakIdP) Issuer() string { return k.issuer }
func (k *keycloakIdP) Name() string   { return "Keycloak " + k.issuer }

var formAction = regexp.MustCompile(`<form[^>]+id="kc-form-login"[^>]+action="([^"]+)"`)

func (k *keycloakIdP) Token(t *testing.T, name string) string {
	t.Helper()
	if tok, ok := k.cache[name]; ok {
		return tok
	}
	const redirect = "http://127.0.0.1:18350/callback"
	jar, _ := cookiejar.New(nil)
	hc := &http.Client{Jar: jar, Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	verifier := base64.RawURLEncoding.EncodeToString([]byte(randUUID() + randUUID()))
	ch := sha256.Sum256([]byte(verifier))
	q := url.Values{"client_id": {"bb-portal"}, "response_type": {"code"}, "scope": {"openid email profile"},
		"redirect_uri": {redirect}, "state": {randUUID()}, "nonce": {randUUID()},
		"code_challenge": {base64.RawURLEncoding.EncodeToString(ch[:])}, "code_challenge_method": {"S256"}}
	resp, err := hc.Get(k.issuer + "/protocol/openid-connect/auth?" + q.Encode())
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := formAction.FindSubmatch(page)
	if m == nil {
		t.Fatalf("keycloak login form not found (status %d)", resp.StatusCode)
	}
	resp, err = hc.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {name}, "password": {k.passwords[name]}, "credentialId": {""}})
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	loc, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || loc.Query().Get("code") == "" {
		t.Fatalf("login of %s did not return a code (status %d)", name, resp.StatusCode)
	}
	resp, err = hc.PostForm(k.issuer+"/protocol/openid-connect/token", url.Values{"grant_type": {"authorization_code"},
		"code": {loc.Query().Get("code")}, "redirect_uri": {redirect}, "client_id": {"bb-portal"}, "code_verifier": {verifier}})
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var tr struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tr); err != nil || tr.AccessToken == "" {
		t.Fatalf("token exchange for %s: status %d %v", name, resp.StatusCode, err)
	}
	k.cache[name] = tr.AccessToken
	return tr.AccessToken
}

// claims decodes (without verifying: the server verifies) the payload of a JWT.
func claims(t *testing.T, tok string) map[string]any {
	t.Helper()
	p := strings.Split(tok, ".")
	if len(p) != 3 {
		t.Fatal("not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(p[1])
	if err != nil {
		t.Fatal(err)
	}
	var c map[string]any
	if err := json.Unmarshal(b, &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func randUUID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}
