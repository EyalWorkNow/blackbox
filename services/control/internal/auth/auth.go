// Package auth validates OIDC access tokens (IAM-01) and resolves the verified
// subject to its tenant memberships. Shared by every product: the tenant of a
// request is derived ONLY from these memberships, never from headers, bodies
// or token claims.
package auth

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
)

// Principal is a validated caller. Email is a verified attribute, never identity.
type Principal struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
}

// ErrUnauthenticated covers every token failure; callers answer AUTH_REQUIRED
// without detail.
var ErrUnauthenticated = errors.New("unauthenticated")

// Verifier checks signature (issuer JWKS), iss, aud ∋ Audience, exp/nbf, the
// Keycloak token type (an ID token is not an access token) and azp.
type Verifier struct {
	v          *oidc.IDTokenVerifier
	allowedAZP []string
}

type Config struct {
	Issuer     string
	Audience   string   // resource-server client id, e.g. bb-control
	AllowedAZP []string // clients allowed to call the API, e.g. bb-portal, bb-desktop
	HTTPClient *http.Client
	Now        func() time.Time // tests only
}

// NewVerifier performs OIDC discovery; the discovered issuer must equal Issuer
// exactly (go-oidc enforces this).
func NewVerifier(ctx context.Context, c Config) (*Verifier, error) {
	if c.Issuer == "" || c.Audience == "" || len(c.AllowedAZP) == 0 {
		return nil, errors.New("auth: issuer, audience and allowed azp are required")
	}
	hc := c.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 10 * time.Second}
	}
	// The key set refreshes in the background with this context: keep it long-lived.
	pctx := oidc.ClientContext(context.WithoutCancel(ctx), hc)
	p, err := oidc.NewProvider(pctx, c.Issuer)
	if err != nil {
		return nil, fmt.Errorf("auth: discovery: %w", err)
	}
	v := p.Verifier(&oidc.Config{
		ClientID:             c.Audience,
		SupportedSigningAlgs: []string{oidc.RS256, oidc.PS256, oidc.ES256},
		Now:                  c.Now,
	})
	return &Verifier{v: v, allowedAZP: c.AllowedAZP}, nil
}

type claims struct {
	Typ           string `json:"typ"`
	AZP           string `json:"azp"`
	Email         string `json:"email"`
	EmailVerified bool   `json:"email_verified"`
}

// Verify validates a raw JWT access token.
func (v *Verifier) Verify(ctx context.Context, raw string) (Principal, error) {
	if raw == "" || len(raw) > 16<<10 {
		return Principal{}, ErrUnauthenticated
	}
	tok, err := v.v.Verify(ctx, raw)
	if err != nil {
		return Principal{}, ErrUnauthenticated
	}
	var c claims
	if err := tok.Claims(&c); err != nil {
		return Principal{}, ErrUnauthenticated
	}
	// Keycloak marks access tokens typ=Bearer; ID/refresh tokens must not pass.
	if !strings.EqualFold(c.Typ, "Bearer") || !slices.Contains(v.allowedAZP, c.AZP) {
		return Principal{}, ErrUnauthenticated
	}
	if tok.Subject == "" || len(tok.Subject) > 512 || len(tok.Issuer) > 512 {
		return Principal{}, ErrUnauthenticated
	}
	return Principal{Issuer: tok.Issuer, Subject: tok.Subject, Email: c.Email, EmailVerified: c.EmailVerified}, nil
}

// BearerToken extracts the token from "Authorization: Bearer <jwt>" only
// (no cookies, no query parameters).
func BearerToken(r *http.Request) string {
	h := r.Header.Get("Authorization")
	const p = "Bearer "
	if len(h) <= len(p) || !strings.EqualFold(h[:len(p)], p) {
		return ""
	}
	return strings.TrimSpace(h[len(p):])
}
