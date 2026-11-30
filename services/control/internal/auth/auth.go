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
// ACR, AMR and AuthTime describe how the user authenticated (OIDC Core 2,
// RFC 8176); they are only as trustworthy as the issuer's configuration.
type Principal struct {
	Issuer        string
	Subject       string
	Email         string
	EmailVerified bool
	ACR           string
	AMR           []string
	AuthTime      time.Time // zero when the token has no auth_time
	JKT           string    // cnf.jkt: thumbprint of the DPoP key the token is bound to ("" = not bound)
	AZP           string    // the client the token was issued to (azp)
}

// StepUp is a step-up authentication requirement (RFC 9470): the token must
// prove a strong method — an AMR value in AMR or an ACR value in ACR — from an
// authentication no older than MaxAge. An empty requirement is invalid
// (fail closed), never "anything goes".
type StepUp struct {
	AMR    []string // e.g. otp, hwk, mfa
	ACR    []string
	MaxAge time.Duration
}

func (s StepUp) Valid() error {
	if len(s.AMR) == 0 && len(s.ACR) == 0 {
		return errors.New("auth: step-up requires at least one AMR or ACR value")
	}
	if s.MaxAge <= 0 || s.MaxAge > 24*time.Hour {
		return errors.New("auth: step-up max age must be in (0, 24h]")
	}
	return nil
}

// Satisfied reports whether p meets the requirement at now. A token issued
// for an authentication in the future (beyond one minute of clock skew) fails.
func (s StepUp) Satisfied(p Principal, now time.Time) bool {
	if s.Valid() != nil || p.AuthTime.IsZero() {
		return false
	}
	if age := now.Sub(p.AuthTime); age > s.MaxAge || age < -time.Minute {
		return false
	}
	if p.ACR != "" && slices.Contains(s.ACR, p.ACR) {
		return true
	}
	for _, m := range p.AMR {
		if slices.Contains(s.AMR, m) {
			return true
		}
	}
	return false
}

// Challenge is the RFC 9470 WWW-Authenticate value for an unmet requirement.
func (s StepUp) Challenge() string {
	c := `Bearer error="insufficient_user_authentication", error_description="multi-factor authentication required"`
	if len(s.ACR) > 0 {
		c += `, acr_values="` + strings.Join(s.ACR, " ") + `"`
	}
	return c + fmt.Sprintf(", max_age=%d", int(s.MaxAge.Seconds()))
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
	Typ           string   `json:"typ"`
	AZP           string   `json:"azp"`
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	ACR           string   `json:"acr"`
	AMR           []string `json:"amr"`
	AuthTime      int64    `json:"auth_time"`
	Cnf           struct {
		JKT string `json:"jkt"`
	} `json:"cnf"`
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
	// A DPoP-bound Keycloak access token is typ=DPoP and must carry cnf.jkt.
	isAT := strings.EqualFold(c.Typ, "Bearer") || (strings.EqualFold(c.Typ, "DPoP") && c.Cnf.JKT != "")
	if !isAT || !slices.Contains(v.allowedAZP, c.AZP) {
		return Principal{}, ErrUnauthenticated
	}
	if tok.Subject == "" || len(tok.Subject) > 512 || len(tok.Issuer) > 512 {
		return Principal{}, ErrUnauthenticated
	}
	if len(c.AMR) > 16 || len(c.ACR) > 64 {
		return Principal{}, ErrUnauthenticated
	}
	if len(c.Cnf.JKT) > 128 {
		return Principal{}, ErrUnauthenticated
	}
	p := Principal{Issuer: tok.Issuer, Subject: tok.Subject, Email: c.Email, EmailVerified: c.EmailVerified, ACR: c.ACR, AMR: c.AMR, JKT: c.Cnf.JKT, AZP: c.AZP}
	if c.AuthTime > 0 {
		p.AuthTime = time.Unix(c.AuthTime, 0)
	}
	return p, nil
}

// AccessToken returns the token and its scheme ("Bearer" or "DPoP", RFC 9449
// §7.1) from the Authorization header only.
func AccessToken(r *http.Request) (tok, scheme string) {
	h := r.Header.Get("Authorization")
	for _, p := range []string{"Bearer ", "DPoP "} {
		if len(h) > len(p) && strings.EqualFold(h[:len(p)], p) {
			return strings.TrimSpace(h[len(p):]), strings.TrimSpace(p)
		}
	}
	return "", ""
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
