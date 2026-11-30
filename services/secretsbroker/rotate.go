package secretsbroker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
)

// Rotator rotates credentials as the "rotator" workload identity, which can
// rotate and overwrite but cannot read any secret. It is an operations
// component, separate from the Broker. Rotation is not yet recorded in the
// revocation ledger (secrets-architecture.md §8, O4).
type Rotator struct {
	BaoAddr    string // https:// unless AllowInsecureTransport
	Identity   IdentitySource
	HTTPClient *http.Client // redirects are never followed (wrapped)
	// AllowInsecureTransport permits http:// OpenBao. Dev/test only.
	AllowInsecureTransport bool
}

func (r Rotator) with(ctx context.Context, fn func(hc *http.Client, tok string) error) error {
	if err := checkURL(r.BaoAddr, r.AllowInsecureTransport); err != nil {
		return err
	}
	hc := noRedirects(r.HTTPClient)
	jwt, err := r.Identity.Token(ctx, Workload{Role: RoleRotator}, Grant{})
	if err != nil {
		return err
	}
	tok, _, err := LoginJWT(ctx, hc, r.BaoAddr, RoleRotator, jwt)
	if err != nil {
		return err
	}
	defer func() {
		_, _ = Call(context.Background(), hc, r.BaoAddr, http.MethodPost, tok, "auth/token/revoke-self", nil, nil)
	}()
	return fn(hc, tok)
}

func expect(code int, err error) error {
	if err != nil {
		return err
	}
	if code < 200 || code >= 300 {
		return fmt.Errorf("HTTP %d", code)
	}
	return nil
}

// RotateDBRoot rotates the database engine's root credential for tenant. The
// previous root password stops working; the new one is never returned.
func (r Rotator) RotateDBRoot(ctx context.Context, tenant string) error {
	if !nameRE.MatchString(tenant) {
		return ErrBadWorkload
	}
	return r.with(ctx, func(hc *http.Client, tok string) error {
		code, err := Call(ctx, hc, r.BaoAddr, http.MethodPost, tok, "database/rotate-root/"+tenant, map[string]any{}, nil)
		return expect(code, err)
	})
}

// RotateSecret writes a new version of kv/data/<tenant>/<secret> (field
// "token"). Retiring the old value at the upstream is the upstream's job.
func (r Rotator) RotateSecret(ctx context.Context, tenant, secret, value string) error {
	if !nameRE.MatchString(tenant) || !nameRE.MatchString(secret) {
		return ErrBadWorkload
	}
	if len(value) < 8 {
		return errors.New("secret too short")
	}
	return r.with(ctx, func(hc *http.Client, tok string) error {
		code, err := Call(ctx, hc, r.BaoAddr, http.MethodPost, tok, "kv/data/"+tenant+"/"+secret, map[string]any{"data": map[string]string{"token": value}}, nil)
		return expect(code, err)
	})
}
