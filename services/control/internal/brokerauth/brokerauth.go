// Package brokerauth binds the Secrets Broker (services/secretsbroker) to the
// Security Supervisor (services/control/internal/supervisor). It closes VAULT
// F1: the workload-identity issuer used to sign a JWT for any workload the
// broker named, so a compromised broker could act as every agent it served.
//
// Two enforcement points verify the same capability, each with the
// Supervisor's Verifier and its own database role:
//
//   - Authorizer (in the broker; RoleEnforcer): offline checks, then
//     sup.consume (one use, atomically).
//   - Issuer (the workload-identity issuer; RoleIdentity; holds the JWT
//     signing key, which the broker never sees): offline checks again, derives
//     the workload from the capability's resource (refusing a broker-named
//     workload that differs), then sup.mint_identity (at most one identity per
//     consumed use, revocation and kill re-checked), then signs a JWT bound to
//     the capability: jti/bb_cap = capability id, bb_tenant_id, bb_op,
//     bb_resource, bb_device, exp <= capability expiry. OpenBao maps the scope
//     claims into the templated ACL, so the JWT reaches only that scope.
//
// The capability operation is "secret.use"; the brokered operation and the
// vault scope are part of the resource (secretsbroker.Resource).
package brokerauth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
	"github.com/EyalWorkNow/blackbox/services/secretsbroker"
)

// Operation is the Supervisor operation a broker capability must carry.
const Operation supervisor.Operation = "secret.use"

// ErrDenied wraps every refusal of this package.
var ErrDenied = errors.New("brokerauth: denied")

// Tenant maps a broker tenant name (the OpenBao path segment) to its
// Supervisor tenant.
type Tenant struct {
	ID        string            // Supervisor tenant id (canonical UUID)
	IssuerKey ed25519.PublicKey // that tenant's Supervisor issuer public key
}

// Tenants is the trusted tenant map, configured on each side independently.
type Tenants map[string]Tenant

// verify parses g's resource strictly, checks it names g.Op, and verifies the
// capability with a Verifier for the resource's tenant using online.
func (ts Tenants) verify(ctx context.Context, g secretsbroker.Grant, online supervisor.Online, pv int, now func() time.Time) (secretsbroker.Workload, *supervisor.Capability, error) {
	w, op, err := secretsbroker.ParseResource(g.Resource)
	if err != nil || op != g.Op {
		return w, nil, errors.Join(ErrDenied, errors.New("resource is not canonical or names another operation"))
	}
	t, ok := ts[w.Tenant]
	if !ok || online == nil {
		return w, nil, errors.Join(ErrDenied, errors.New("tenant not served"))
	}
	v := &supervisor.Verifier{Tenant: t.ID, IssuerKey: t.IssuerKey, Online: online, PolicyVersion: pv, Now: now}
	c, err := v.Verify(ctx, string(g.Cap), supervisor.Request{Subject: w.Agent, Operation: Operation, Resource: g.Resource})
	if err != nil {
		return w, nil, errors.Join(ErrDenied, err)
	}
	return w, c, nil
}

// Authorizer implements secretsbroker.Authorizer with the Supervisor's
// Verifier. Online is supervisor.PGEnforcer with the broker's enforcer role.
type Authorizer struct {
	Tenants       Tenants
	Online        supervisor.Online
	PolicyVersion int
	Now           func() time.Time
}

// Verify verifies and consumes g.Cap for exactly g.Op on g.Resource. The
// subject is the agent named in the resource, which the broker derives from
// the agent's channel.
func (a *Authorizer) Verify(ctx context.Context, g secretsbroker.Grant) error {
	_, _, err := a.Tenants.verify(ctx, g, a.Online, a.PolicyVersion, a.Now)
	return err
}

// Issuer implements secretsbroker.IdentitySource. It holds the JWT signing key
// and runs outside the broker (Supervisor side). Online is
// supervisor.PGIdentity with the issuer's RoleIdentity role.
type Issuer struct {
	Tenants       Tenants
	Online        supervisor.Online
	PolicyVersion int
	Signer        *secretsbroker.JWTIssuer
	// LeaseAdmin lets the issuer sign the lease-admin identity the broker uses
	// for Terminate. That identity can only revoke and disable (denial of
	// service), so it is not capability-bound; see vault.md §3.
	LeaseAdmin bool
	Now        func() time.Time
}

// Token signs an agent-op JWT only for the workload the verified capability
// names. Rotator identities are never signed here.
func (i *Issuer) Token(ctx context.Context, w secretsbroker.Workload, g secretsbroker.Grant) (string, error) {
	if i.Signer == nil {
		return "", ErrDenied
	}
	switch w.Role {
	case secretsbroker.RoleLeaseAdmin:
		if !i.LeaseAdmin || g.Cap != nil || g.Resource != "" {
			return "", ErrDenied
		}
		return i.Signer.Token(ctx, w, secretsbroker.Grant{})
	case secretsbroker.RoleAgentOp:
	default:
		return "", ErrDenied
	}
	// Confused deputy: the broker may not ask for a workload other than the
	// one the capability's resource names. Checked before the online step, so
	// a mismatched request does not spend the identity of a consumed use.
	if pw, _, err := secretsbroker.ParseResource(g.Resource); err != nil || pw != w {
		return "", errors.Join(ErrDenied, errors.New("requested workload is not the capability's scope"))
	}
	pw, c, err := i.Tenants.verify(ctx, g, i.Online, i.PolicyVersion, i.Now)
	if err != nil {
		return "", err
	}
	if pw != w || c.Subject != w.Agent {
		return "", ErrDenied
	}
	return i.Signer.Sign(w, secretsbroker.Binding{CapID: c.ID, TenantID: c.Tenant, Op: g.Op, Resource: g.Resource,
		Device: c.Constraints["device"], NotAfter: time.Unix(c.ExpiresAt, 0)})
}
