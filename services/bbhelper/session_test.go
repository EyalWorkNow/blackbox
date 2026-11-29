package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"golang.org/x/oauth2"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
)

func sessionJSON(t *testing.T, s *session) []byte {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestSessionRoundTripKeepsDPoPBinding(t *testing.T) {
	key, _ := dpop.NewKey()
	now := time.Now()
	s := encodeSession(key, &oauth2.Token{AccessToken: "at", Expiry: now.Add(5 * time.Minute)})
	if s == nil {
		t.Fatal("no session")
	}
	k2, tok, ok := readSession(bytes.NewReader(sessionJSON(t, s)), now)
	if !ok || tok.AccessToken != "at" {
		t.Fatalf("round trip failed: ok=%v", ok)
	}
	a, _ := dpop.Thumbprint(key)
	b, _ := dpop.Thumbprint(k2)
	if a != b {
		t.Fatal("DPoP key changed: token would no longer be bound to it")
	}
}

func TestSessionRejected(t *testing.T) {
	key, _ := dpop.NewKey()
	now := time.Now()
	pub, _ := jwk.PublicKeyOf(key)
	pubRaw, _ := json.Marshal(pub)
	good := encodeSession(key, &oauth2.Token{AccessToken: "at", Expiry: now.Add(5 * time.Minute)})
	cases := map[string][]byte{
		"empty":          nil,
		"not json":       []byte("nope"),
		"expired":        sessionJSON(t, &session{DPoPJWK: good.DPoPJWK, AccessToken: "at", ExpiresAt: now.Add(-time.Minute).Unix()}),
		"near expiry":    sessionJSON(t, &session{DPoPJWK: good.DPoPJWK, AccessToken: "at", ExpiresAt: now.Add(10 * time.Second).Unix()}),
		"no expiry":      sessionJSON(t, &session{DPoPJWK: good.DPoPJWK, AccessToken: "at"}),
		"no token":       sessionJSON(t, &session{DPoPJWK: good.DPoPJWK, ExpiresAt: good.ExpiresAt}),
		"public key":     sessionJSON(t, &session{DPoPJWK: pubRaw, AccessToken: "at", ExpiresAt: good.ExpiresAt}),
		"oversized":      []byte(`{"access_token":"` + strings.Repeat("a", maxSessionBytes) + `"}`),
		"key not object": sessionJSON(t, &session{DPoPJWK: json.RawMessage(`"x"`), AccessToken: "at", ExpiresAt: good.ExpiresAt}),
	}
	for name, in := range cases {
		if _, _, ok := readSession(bytes.NewReader(in), now); ok {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestTokenWithoutExpiryIsNeverCached(t *testing.T) {
	key, _ := dpop.NewKey()
	if encodeSession(key, &oauth2.Token{AccessToken: "at"}) != nil {
		t.Fatal("token without expiry must not be handed out for caching")
	}
}
