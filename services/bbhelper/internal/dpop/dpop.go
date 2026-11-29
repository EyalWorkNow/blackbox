// Package dpop creates and verifies RFC 9449 DPoP proofs with lestrrat-go/jwx (no custom
// cryptography). The gateway verifies the client's proof and creates its own proof for
// the upstream KAS hop.
package dpop

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// allowed proof algorithms (asymmetric only, never "none").
var allowedAlgs = map[jwa.SignatureAlgorithm]bool{jwa.ES256: true, jwa.ES384: true, jwa.RS256: true, jwa.PS256: true}

// NewKey returns a fresh in-memory ES256 private JWK.
func NewKey() (jwk.Key, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	k, err := jwk.FromRaw(priv)
	if err != nil {
		return nil, err
	}
	if err := k.Set(jwk.AlgorithmKey, jwa.ES256); err != nil {
		return nil, err
	}
	return k, nil
}

// Thumbprint returns the RFC 7638 SHA-256 thumbprint (base64url) of key's public part.
func Thumbprint(key jwk.Key) (string, error) {
	pub, err := jwk.PublicKeyOf(key)
	if err != nil {
		return "", err
	}
	tp, err := pub.Thumbprint(crypto.SHA256)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(tp), nil
}

// ATH returns base64url(SHA-256(accessToken)).
func ATH(accessToken string) string {
	h := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

// NewID returns 128 random bits, base64url.
func NewID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// Proof creates a DPoP proof for method and target URL, bound to accessToken (ath) when
// accessToken is non-empty.
func Proof(key jwk.Key, method, target, accessToken string) (string, error) {
	pub, err := jwk.PublicKeyOf(key)
	if err != nil {
		return "", err
	}
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.TypeKey, "dpop+jwt")
	if err := hdr.Set(jws.JWKKey, pub); err != nil {
		return "", err
	}
	b := jwt.NewBuilder().JwtID(NewID()).IssuedAt(time.Now()).Claim("htm", method).Claim("htu", target)
	if accessToken != "" {
		b = b.Claim("ath", ATH(accessToken))
	}
	tok, err := b.Build()
	if err != nil {
		return "", err
	}
	alg := key.Algorithm()
	sa, ok := alg.(jwa.SignatureAlgorithm)
	if !ok || !allowedAlgs[sa] {
		return "", fmt.Errorf("unsupported DPoP key algorithm %v", alg)
	}
	out, err := jwt.Sign(tok, jwt.WithKey(sa, key, jws.WithProtectedHeaders(hdr)))
	return string(out), err
}

// NormalizeURL lowercases scheme and host, strips default ports, query and fragment.
func NormalizeURL(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid URL")
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host + u.EscapedPath(), nil
}

// Replay is an in-memory jti replay cache (single process; see limitations in B-opentdf.md).
type Replay struct {
	mu   sync.Mutex
	seen map[string]time.Time
}

func NewReplay() *Replay { return &Replay{seen: map[string]time.Time{}} }

// Use records jti until exp and reports false if it was already seen.
func (r *Replay) Use(jti string, exp time.Time) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now()
	for k, t := range r.seen {
		if now.After(t) {
			delete(r.seen, k)
		}
	}
	if _, ok := r.seen[jti]; ok {
		return false
	}
	r.seen[jti] = exp
	return true
}

// Verified is the result of a successful proof verification.
type Verified struct {
	Key        jwk.Key // public key from the proof header
	Thumbprint string
}

// Verify checks a DPoP proof: typ, asymmetric alg, embedded public JWK, signature, htm,
// htu, iat within maxAge (and not in the future beyond skew), unique jti, ath for
// accessToken, and that the key thumbprint equals wantJKT (the token's cnf.jkt).
func Verify(proof, method, target, accessToken, wantJKT string, maxAge time.Duration, replay *Replay) (*Verified, error) {
	if proof == "" {
		return nil, errors.New("missing DPoP proof")
	}
	msg, err := jws.Parse([]byte(proof))
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, errors.New("DPoP proof not a single-signature JWS")
	}
	h := msg.Signatures()[0].ProtectedHeaders()
	if h.Type() != "dpop+jwt" {
		return nil, errors.New("DPoP proof typ must be dpop+jwt")
	}
	alg := h.Algorithm()
	if !allowedAlgs[alg] {
		return nil, fmt.Errorf("DPoP proof alg %q not allowed", alg)
	}
	pub := h.JWK()
	if pub == nil {
		return nil, errors.New("DPoP proof has no jwk header")
	}
	if ak, ok := pub.(jwk.AsymmetricKey); !ok || ak.IsPrivate() {
		return nil, errors.New("DPoP proof jwk must be an asymmetric public key")
	}
	tok, err := jwt.Parse([]byte(proof), jwt.WithKey(alg, pub), jwt.WithValidate(false))
	if err != nil {
		return nil, errors.New("DPoP proof signature invalid")
	}
	if v, _ := tok.Get("htm"); v != method {
		return nil, errors.New("DPoP proof htm mismatch")
	}
	htu, _ := tok.Get("htu")
	hs, _ := htu.(string)
	gotU, err1 := NormalizeURL(hs)
	wantU, err2 := NormalizeURL(target)
	if err1 != nil || err2 != nil || gotU != wantU {
		return nil, errors.New("DPoP proof htu mismatch")
	}
	iat := tok.IssuedAt()
	now := time.Now()
	if iat.IsZero() || now.Sub(iat) > maxAge || iat.Sub(now) > 5*time.Second {
		return nil, errors.New("DPoP proof iat outside window")
	}
	if accessToken != "" {
		if v, _ := tok.Get("ath"); v != ATH(accessToken) {
			return nil, errors.New("DPoP proof ath mismatch")
		}
	}
	tp, err := Thumbprint(pub)
	if err != nil {
		return nil, errors.New("DPoP proof jwk thumbprint failed")
	}
	if wantJKT == "" || tp != wantJKT {
		return nil, errors.New("DPoP key does not match token cnf.jkt")
	}
	if tok.JwtID() == "" || replay == nil || !replay.Use(tok.JwtID(), iat.Add(maxAge+5*time.Second)) {
		return nil, errors.New("DPoP proof jti missing or replayed")
	}
	return &Verified{Key: pub, Thumbprint: tp}, nil
}
