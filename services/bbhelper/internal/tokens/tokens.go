// Package tokens validates user access tokens from the IdP (Keycloak) and issues the
// short-lived KAS tokens that are the only credential upstream KAS accepts (ADR-0006).
package tokens

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
)

var userAlgs = map[jwa.SignatureAlgorithm]bool{jwa.RS256: true, jwa.ES256: true, jwa.PS256: true}

// User is a validated IdP access token.
type User struct {
	Raw      string
	Subject  string
	Username string
	ClientID string // azp
	JKT      string // cnf.jkt (DPoP binding)
	Roles    []string
}

// Validator validates IdP access tokens against one issuer, one audience and a JWKS.
type Validator struct {
	Issuer   string
	Audience string
	JWKSURL  string
	Skew     time.Duration
	cache    *jwk.Cache
}

// NewValidator registers the JWKS URL in an auto-refreshing cache and fetches it once.
func NewValidator(ctx context.Context, issuer, audience, jwksURL string) (*Validator, error) {
	if issuer == "" || audience == "" || jwksURL == "" {
		return nil, errors.New("issuer, audience and JWKS URL are required")
	}
	c := jwk.NewCache(ctx)
	if err := c.Register(jwksURL, jwk.WithMinRefreshInterval(5*time.Minute), jwk.WithHTTPClient(&http.Client{Timeout: 10 * time.Second})); err != nil {
		return nil, err
	}
	return &Validator{Issuer: issuer, Audience: audience, JWKSURL: jwksURL, Skew: 5 * time.Second, cache: c}, nil
}

// Validate verifies signature (kid from the JWKS, asymmetric alg only), iss, aud, exp,
// nbf, iat, and requires a DPoP binding (cnf.jkt).
func (v *Validator) Validate(ctx context.Context, raw string) (*User, error) {
	msg, err := jws.Parse([]byte(raw))
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, errors.New("token not a single-signature JWS")
	}
	if alg := msg.Signatures()[0].ProtectedHeaders().Algorithm(); !userAlgs[alg] {
		return nil, fmt.Errorf("token alg %q not allowed", alg)
	}
	set, err := v.cache.Get(ctx, v.JWKSURL)
	if err != nil {
		return nil, fmt.Errorf("JWKS unavailable: %w", err)
	}
	tok, err := jwt.Parse([]byte(raw),
		jwt.WithKeySet(set, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithValidate(true),
		jwt.WithIssuer(v.Issuer),
		jwt.WithAudience(v.Audience),
		jwt.WithAcceptableSkew(v.Skew),
		jwt.WithRequiredClaim(jwt.ExpirationKey),
		jwt.WithRequiredClaim(jwt.SubjectKey),
	)
	if err != nil {
		return nil, fmt.Errorf("token rejected: %w", err)
	}
	u := &User{Raw: raw, Subject: tok.Subject()}
	if s, ok := tok.Get("preferred_username"); ok {
		u.Username, _ = s.(string)
	}
	if s, ok := tok.Get("azp"); ok {
		u.ClientID, _ = s.(string)
	}
	if c, ok := tok.Get("cnf"); ok {
		if m, ok := c.(map[string]any); ok {
			u.JKT, _ = m["jkt"].(string)
		}
	}
	if ra, ok := tok.Get("realm_access"); ok {
		if m, ok := ra.(map[string]any); ok {
			if rs, ok := m["roles"].([]any); ok {
				for _, r := range rs {
					if s, ok := r.(string); ok {
						u.Roles = append(u.Roles, s)
					}
				}
			}
		}
	}
	if u.JKT == "" {
		return nil, errors.New("token is not DPoP-bound")
	}
	return u, nil
}

// HasRole reports whether the user has realm role r.
func (u *User) HasRole(r string) bool { return slices.Contains(u.Roles, r) }

// Issuer mints gateway tokens. Its signing key exists only in gateway memory and is
// regenerated at every start; KAS fetches the public half from JWKSHandler.
type Issuer struct {
	URL      string // iss; also the base of discovery and JWKS URLs
	Audience string
	key      jwk.Key
	pubSet   jwk.Set
}

func NewIssuer(issuerURL, audience string) (*Issuer, error) {
	if issuerURL == "" || audience == "" || strings.HasSuffix(issuerURL, "/") {
		return nil, errors.New("issuer URL (no trailing slash) and audience are required")
	}
	k, err := dpop.NewKey()
	if err != nil {
		return nil, err
	}
	tp, err := dpop.Thumbprint(k)
	if err != nil {
		return nil, err
	}
	_ = k.Set(jwk.KeyIDKey, tp[:16])
	_ = k.Set(jwk.KeyUsageKey, "sig")
	pub, err := jwk.PublicKeyOf(k)
	if err != nil {
		return nil, err
	}
	set := jwk.NewSet()
	_ = set.AddKey(pub)
	return &Issuer{URL: issuerURL, Audience: audience, key: k, pubSet: set}, nil
}

// JWKSPath and DiscoveryPath are served by the gateway.
const (
	JWKSPath      = "/bb/v1/jwks"
	DiscoveryPath = "/.well-known/openid-configuration"
)

// Mint returns a signed token for sub, bound to jkt (DPoP), valid for ttl, with extra claims.
func (i *Issuer) Mint(sub, jkt string, ttl time.Duration, extra map[string]any) (string, error) {
	now := time.Now()
	b := jwt.NewBuilder().Issuer(i.URL).Audience([]string{i.Audience}).Subject(sub).
		IssuedAt(now).NotBefore(now).Expiration(now.Add(ttl)).JwtID(dpop.NewID()).
		Claim("azp", "bbkasgw").Claim("cnf", map[string]any{"jkt": jkt})
	for k, v := range extra {
		b = b.Claim(k, v)
	}
	tok, err := b.Build()
	if err != nil {
		return "", err
	}
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.TypeKey, "at+jwt")
	out, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, i.key, jws.WithProtectedHeaders(hdr)))
	return string(out), err
}

// DiscoveryHandler serves the minimal OIDC discovery document KAS needs (issuer, jwks_uri).
func (i *Issuer) DiscoveryHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                i.URL,
		"jwks_uri":                              i.URL + JWKSPath,
		"token_endpoint":                        i.URL + "/bb/v1/admin-token", // admin service account only
		"id_token_signing_alg_values_supported": []string{"ES256"},
		"response_types_supported":              []string{},
		"subject_types_supported":               []string{"public"},
	})
}

func (i *Issuer) JWKSHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/jwk-set+json")
	_ = json.NewEncoder(w).Encode(i.pubSet)
}
