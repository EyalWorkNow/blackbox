package secretsbroker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"regexp"
	"time"
)

// Workload is the identity a short-lived token is issued for. Every field is
// copied into a signed JWT claim; OpenBao maps tenant/agent/db/kv into entity
// alias metadata, and the agent-op ACL policy is templated on that metadata,
// so a token can reach exactly one tenant, one agent and one secret.
type Workload struct {
	Role   string // OpenBao JWT role: "agent-op", "lease-admin", "rotator"
	Tenant string
	Agent  string
	DB     string // database alias (agent-op only; empty otherwise)
	KV     string // KV secret name (agent-op only; empty otherwise)
}

// Subject is deterministic per (role, tenant, agent, scope). OpenBao keys the
// entity alias by it, so two concurrent logins with the same subject always
// carry identical metadata (no cross-scope race on shared alias metadata).
func (w Workload) Subject() string {
	if w.Role != RoleAgentOp {
		return "ops/" + w.Role
	}
	s := w.Tenant + "/" + w.Agent
	if w.DB != "" {
		s += "/db/" + w.DB
	}
	if w.KV != "" {
		s += "/kv/" + w.KV
	}
	return s
}

// JWT roles configured in OpenBao (bound_claims bb_role = role name).
const (
	RoleAgentOp    = "agent-op"
	RoleLeaseAdmin = "lease-admin"
	RoleRotator    = "rotator"
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,39}$`)

// ErrBadWorkload is returned for names that could break ACL templating
// ("/", "*", "+", "{{", "..", upper case, empty).
var ErrBadWorkload = errors.New("invalid workload identity")

// Validate rejects names that are not plain identifiers. Templated policy
// paths interpolate these values, so they must never contain path syntax.
func (w Workload) Validate() error {
	switch w.Role {
	case RoleAgentOp:
		if !nameRE.MatchString(w.Tenant) || !nameRE.MatchString(w.Agent) {
			return ErrBadWorkload
		}
		if (w.DB == "") == (w.KV == "") { // exactly one scope per token
			return ErrBadWorkload
		}
		for _, v := range []string{w.DB, w.KV} {
			if v != "" && !nameRE.MatchString(v) {
				return ErrBadWorkload
			}
		}
	case RoleLeaseAdmin, RoleRotator:
		if w.Tenant != "" || w.Agent != "" || w.DB != "" || w.KV != "" {
			return ErrBadWorkload
		}
	default:
		return ErrBadWorkload
	}
	return nil
}

// Grant is what the broker presents for one operation: the agent's capability
// and the exact brokered operation and canonical resource (see Resource) it
// must authorize. The broker passes the same Grant to the Authorizer and to the
// IdentitySource.
type Grant struct {
	Cap      []byte
	Op       string
	Resource string
}

// IdentitySource issues a short-lived workload identity token (a JWT) that the
// broker exchanges at OpenBao's JWT auth method for a scoped vault token.
//
// For RoleAgentOp the source MUST itself verify g.Cap for exactly
// (g.Op, g.Resource), derive the workload from that verified resource, and
// refuse when w differs (VAULT F1: the broker is not trusted to name the
// workload). The production implementation is the Supervisor-side issuer in
// services/control/internal/brokerauth. JWTIssuer below does not verify
// capabilities and therefore refuses RoleAgentOp.
type IdentitySource interface {
	Token(ctx context.Context, w Workload, g Grant) (string, error)
}

// Binding is what a capability-verifying issuer embeds into an agent-op JWT.
type Binding struct {
	CapID    string    // Supervisor capability id (UUID); jti = CapID + "." + random
	TenantID string    // Supervisor tenant id (UUID)
	Op       string    // brokered operation (db.query, http.call)
	Resource string    // the canonical resource the capability authorized
	Device   string    // optional device binding from the capability constraints
	NotAfter time.Time // capability expiry: the JWT never outlives it
}

var (
	capIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	// ErrUnbound is returned when an agent-op identity is requested without a
	// verified capability binding.
	ErrUnbound = errors.New("agent-op identity requires a verified capability binding")
)

// JWTIssuer is a minimal EdDSA (Ed25519, crypto/ed25519) JWT signer. It does
// NOT verify capabilities: as an IdentitySource it signs only the operator
// roles (lease-admin, rotator). Agent-op JWTs are signed through Sign by an
// issuer that verified the capability first (brokerauth.Issuer).
type JWTIssuer struct {
	Key      ed25519.PrivateKey
	Issuer   string
	Audience string
	TTL      time.Duration
	Now      func() time.Time
}

// Token implements IdentitySource for operator roles only.
func (j *JWTIssuer) Token(_ context.Context, w Workload, _ Grant) (string, error) {
	if w.Role == RoleAgentOp {
		return "", ErrUnbound
	}
	return j.Sign(w, Binding{})
}

// Sign signs a JWT for w with exp = now + TTL, capped at b.NotAfter. For
// RoleAgentOp, b must name a capability, its operation and resource, and the
// resource must be exactly w's scope; the binding becomes claims (bb_cap,
// bb_tenant_id, bb_op, bb_resource, bb_device) and jti starts with the
// capability id. OpenBao's agent-op role refuses JWTs without bb_cap/bb_op.
func (j *JWTIssuer) Sign(w Workload, b Binding) (string, error) {
	if err := w.Validate(); err != nil {
		return "", err
	}
	now := time.Now
	if j.Now != nil {
		now = j.Now
	}
	t := now()
	exp := t.Add(j.TTL)
	rnd := make([]byte, 16)
	if _, err := rand.Read(rnd); err != nil {
		return "", err
	}
	jti := hex.EncodeToString(rnd)
	claims := map[string]any{"iss": j.Issuer, "sub": w.Subject(), "aud": j.Audience, "bb_role": w.Role}
	if w.Role == RoleAgentOp {
		pw, op, err := ParseResource(b.Resource)
		if err != nil || pw != w || op != b.Op || !capIDRE.MatchString(b.CapID) || b.NotAfter.IsZero() {
			return "", ErrUnbound
		}
		if b.NotAfter.Before(exp) {
			exp = b.NotAfter
		}
		jti = b.CapID + "." + jti[:16]
		claims["bb_cap"], claims["bb_op"], claims["bb_resource"] = b.CapID, b.Op, b.Resource
		for k, v := range map[string]string{"bb_tenant_id": b.TenantID, "bb_device": b.Device} {
			if v != "" {
				claims[k] = v
			}
		}
	} else if b != (Binding{}) {
		return "", ErrBadWorkload
	}
	if !exp.After(t) {
		return "", ErrUnbound
	}
	claims["iat"], claims["nbf"], claims["exp"], claims["jti"] = t.Unix(), t.Unix(), exp.Unix(), jti
	for k, v := range map[string]string{"tenant": w.Tenant, "agent": w.Agent, "db": w.DB, "kv": w.KV} {
		if v != "" {
			claims[k] = v
		}
	}
	return SignJWT(j.Key, claims)
}

// SignJWT encodes and signs claims as a compact JWS with alg EdDSA.
func SignJWT(key ed25519.PrivateKey, claims map[string]any) (string, error) {
	hdr, _ := json.Marshal(map[string]string{"alg": "EdDSA", "typ": "JWT"})
	body, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	enc := base64.RawURLEncoding
	signing := enc.EncodeToString(hdr) + "." + enc.EncodeToString(body)
	return signing + "." + enc.EncodeToString(ed25519.Sign(key, []byte(signing))), nil
}
