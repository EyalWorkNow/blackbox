// Package tokens validates DPoP-bound access tokens: user tokens from the IdP (Keycloak)
// and the control-plane capabilities that upstream KAS accepts (ADR-0011). The gateway
// validates only; it holds no token-signing key.
package tokens

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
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
	Tenant   string // bb_tenant (control-plane capabilities only)
	Asset    string // bb_asset (control-plane capabilities only)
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
	if s, ok := tok.Get("bb_tenant"); ok {
		u.Tenant, _ = s.(string)
	}
	if s, ok := tok.Get("bb_asset"); ok {
		u.Asset, _ = s.(string)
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
