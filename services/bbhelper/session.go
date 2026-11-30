package main

import (
	"encoding/json"
	"io"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"golang.org/x/oauth2"
)

// session is a DPoP-bound access token together with the private DPoP key it is bound
// to (cnf.jkt). With --session-stdin it is exchanged with the desktop viewer over the
// process pipes only: read from stdin, returned in the open result after a fresh login.
// The viewer keeps it in the OS keystore; bbhelper itself never persists it.
// Possession of a session is not authorization: every open still needs a KAS rewrap,
// which the gateway/control plane decide per request (grants, revocation).
type session struct {
	DPoPJWK     json.RawMessage `json:"dpop_jwk"`
	AccessToken string          `json:"access_token"`
	ExpiresAt   int64           `json:"expires_at"` // unix seconds
}

const (
	maxSessionBytes = 32 << 10
	// sessionSkew: a token this close to expiry is not reused.
	sessionSkew = 30 * time.Second
)

// readSession parses the caller's input: a session, or only {"dpop_jwk": <device key>}.
// The private EC key is returned whenever it is well-formed: it is the DEVICE key (the
// key the control plane enrolled), so a fresh login binds its token to the same key.
// The token is reused (ok=true) only when present and not expired or near expiry.
// Anything unexpected means "no key, no session".
func readSession(r io.Reader, now time.Time) (jwk.Key, *oauth2.Token, bool) {
	b, err := io.ReadAll(io.LimitReader(r, maxSessionBytes+1))
	if err != nil || len(b) == 0 || len(b) > maxSessionBytes {
		return nil, nil, false
	}
	var s session
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, nil, false
	}
	key, err := jwk.ParseKey(s.DPoPJWK)
	if err != nil {
		return nil, nil, false
	}
	if ec, ok := key.(jwk.ECDSAPrivateKey); !ok || ec.Crv() != jwa.P256 {
		return nil, nil, false
	}
	if s.AccessToken == "" || s.ExpiresAt == 0 {
		return key, nil, false
	}
	exp := time.Unix(s.ExpiresAt, 0)
	if !now.Add(sessionSkew).Before(exp) {
		return key, nil, false
	}
	return key, &oauth2.Token{AccessToken: s.AccessToken, TokenType: "DPoP", Expiry: exp}, true
}

// encodeSession returns the session to hand back to the caller, or nil if the token
// has no expiry (never cached) or the key cannot be serialized.
func encodeSession(key jwk.Key, tok *oauth2.Token) *session {
	if tok == nil || tok.AccessToken == "" || tok.Expiry.IsZero() {
		return nil
	}
	raw, err := json.Marshal(key)
	if err != nil {
		return nil
	}
	return &session{DPoPJWK: raw, AccessToken: tok.AccessToken, ExpiresAt: tok.Expiry.Unix()}
}
