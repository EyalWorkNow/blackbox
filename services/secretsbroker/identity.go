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

// IdentitySource issues a short-lived workload identity token (a JWT) that the
// broker exchanges at OpenBao's JWT auth method for a scoped vault token. In
// the target architecture this is the Security Supervisor; the broker holds no
// signing key and no static vault token.
type IdentitySource interface {
	Token(ctx context.Context, w Workload) (string, error)
}

// JWTIssuer is a minimal EdDSA (Ed25519, crypto/ed25519) JWT issuer. It is the
// reference/test implementation of IdentitySource.
type JWTIssuer struct {
	Key      ed25519.PrivateKey
	Issuer   string
	Audience string
	TTL      time.Duration
	Now      func() time.Time
}

// Token signs a JWT for w with exp = now + TTL.
func (j *JWTIssuer) Token(_ context.Context, w Workload) (string, error) {
	if err := w.Validate(); err != nil {
		return "", err
	}
	now := time.Now
	if j.Now != nil {
		now = j.Now
	}
	t := now()
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", err
	}
	claims := map[string]any{
		"iss": j.Issuer, "sub": w.Subject(), "aud": j.Audience,
		"iat": t.Unix(), "nbf": t.Unix(), "exp": t.Add(j.TTL).Unix(), "jti": hex.EncodeToString(jti),
		"bb_role": w.Role,
	}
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
