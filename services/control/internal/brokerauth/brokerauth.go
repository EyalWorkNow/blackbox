// Package brokerauth binds the Secrets Broker (services/secretsbroker) to the
// Security Supervisor (services/control/internal/supervisor). It closes VAULT
// F1: the workload-identity issuer used to sign a JWT for any workload the
// broker named, so a compromised broker could act as every agent it served.
//
// Two enforcement points verify the same capability, each with the
// Supervisor's Verifier and its own database role:
//
//   - Authorizer (in the broker; RoleEnforcer bound "secrets-broker"): offline
//     checks, then sup.consume (one use, atomically; records the resource).
//   - Issuer (process cmd/bbidissuer; RoleIdentity bound "identity"; the only
//     holder of the agent JWT key, which OpenBao's auth/jwt-agent mount alone
//     trusts): offline checks again, derives the workload from the
//     capability's resource (refusing a broker-named workload that differs),
//     then sup.mint_identity (one JWT per use the broker consumed, for exactly
//     that resource; revocation and kill re-checked), then signs claims from
//     secretsbroker.AgentClaims (jti/bb_cap = capability id, bb_tenant_id,
//     bb_op, bb_resource; exp <= capability expiry and <= 60 s).
//
// The broker reaches the Issuer over a Unix socket (Server, ListenUnix with a
// peer-uid check, secretsbroker.SocketIdentity).
//
// The capability operation is "secret.use"; the brokered operation and the
// vault scope are part of the resource (secretsbroker.Resource).
package brokerauth

import (
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"sync"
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

// Issuer implements secretsbroker.IdentitySource. It is the ONLY holder of
// AgentKey, the single validation key of OpenBao's auth/jwt-agent mount
// (Provision.AgentKeyPEM). It runs as its own process (cmd/bbidissuer) and the
// broker reaches it over a peer-checked Unix socket (Server, ListenUnix,
// secretsbroker.SocketIdentity). Online is supervisor.PGIdentity with the
// issuer's RoleIdentity role bound as supervisor.BindIdentity.
type Issuer struct {
	Tenants       Tenants
	Online        supervisor.Online
	PolicyVersion int
	AgentKey      ed25519.PrivateKey
	Iss, Aud      string
	TTL           time.Duration // 0 < TTL <= secretsbroker.MaxJWTTTL
	// Ops, when set, signs the lease-admin identity the broker uses for
	// Terminate, with the OPERATOR key (auth/jwt), which must differ from
	// AgentKey. That identity is not capability-bound (vault.md §3): it is
	// rate-limited (LeaseAdminPerMinute, default 6) and every issuance is logged.
	Ops                 *secretsbroker.JWTIssuer
	LeaseAdminPerMinute int
	Log                 io.Writer
	Now                 func() time.Time

	mu      sync.Mutex
	opsSent []time.Time
}

func (i *Issuer) now() time.Time {
	if i.Now != nil {
		return i.Now()
	}
	return time.Now()
}

// Token signs an agent-op JWT only for the workload the verified capability
// names. Rotator identities are never signed here.
func (i *Issuer) Token(ctx context.Context, w secretsbroker.Workload, g secretsbroker.Grant) (string, error) {
	switch w.Role {
	case secretsbroker.RoleLeaseAdmin:
		return i.leaseAdmin(ctx, w, g)
	case secretsbroker.RoleAgentOp:
	default:
		return "", ErrDenied
	}
	// Everything that can make signing fail is checked BEFORE the online step,
	// so a consumed use is not spent on a JWT that is never produced.
	if len(i.AgentKey) != ed25519.PrivateKeySize || i.TTL <= 0 || i.TTL > secretsbroker.MaxJWTTTL {
		return "", errors.Join(ErrDenied, errors.New("issuer misconfigured"))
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
	// After the mint, AgentClaims can fail only if the capability expired in
	// between (Verify checked it just before) or crypto/rand fails; that use
	// then has no JWT (documented in vault.md §3).
	claims, err := secretsbroker.AgentClaims(w, c.ID, c.Tenant, g.Op, g.Resource, i.Iss, i.Aud, i.TTL, i.now(), time.Unix(c.ExpiresAt, 0))
	if err != nil {
		return "", errors.Join(ErrDenied, err)
	}
	return secretsbroker.SignJWT(i.AgentKey, claims)
}

func (i *Issuer) leaseAdmin(ctx context.Context, w secretsbroker.Workload, g secretsbroker.Grant) (string, error) {
	if i.Ops == nil || g.Cap != nil || g.Resource != "" {
		return "", ErrDenied
	}
	if pub, ok := i.Ops.Key.Public().(ed25519.PublicKey); !ok || (len(i.AgentKey) == ed25519.PrivateKeySize && pub.Equal(i.AgentKey.Public())) {
		return "", errors.Join(ErrDenied, errors.New("operator key must differ from the agent key"))
	}
	limit := i.LeaseAdminPerMinute
	if limit <= 0 {
		limit = 6
	}
	now := i.now()
	i.mu.Lock()
	kept := i.opsSent[:0]
	for _, t := range i.opsSent {
		if now.Sub(t) < time.Minute {
			kept = append(kept, t)
		}
	}
	i.opsSent = kept
	if len(i.opsSent) >= limit {
		i.mu.Unlock()
		i.log("deny", "lease-admin rate limit")
		return "", errors.Join(ErrDenied, errors.New("lease-admin rate limit"))
	}
	i.opsSent = append(i.opsSent, now)
	i.mu.Unlock()
	i.log("issue", "lease-admin")
	return i.Ops.Token(ctx, w, secretsbroker.Grant{})
}

func (i *Issuer) log(decision, what string) {
	if i.Log != nil {
		fmt.Fprintf(i.Log, "{\"msg\":\"bbidissuer.operator\",\"decision\":%q,\"what\":%q,\"at\":%q}\n", decision, what, i.now().UTC().Format(time.RFC3339))
	}
}
