package secretsbroker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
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

// Workload roles. Agent-op JWTs log in with RoleAgentDB or RoleAgentKV (each also the name of its templated ACL policy).
const (
	RoleAgentOp    = "agent-op"
	RoleLeaseAdmin = "lease-admin"
	RoleRotator    = "rotator"
)

// OpenBao JWT roles. Agent-op workloads log in on their own auth mount
// (AgentJWTMount), whose ONLY validation key is the capability-verifying
// issuer's (brokerauth). Operator roles log in on OpsJWTMount with a different
// key. A JWT signed with the operator key is therefore refused for every
// agent-op role by OpenBao itself (VAULT F1 review F-A).
const (
	RoleAgentDB   = "agent-db" // agent-op, db.query scope
	RoleAgentKV   = "agent-kv" // agent-op, http.call (KV) scope
	OpsJWTMount   = "jwt"
	AgentJWTMount = "jwt-agent"
)

// MaxJWTTTL caps every workload JWT the shipped signers produce.
const MaxJWTTTL = 60 * time.Second

// LoginRole is the OpenBao JWT role w logs in with.
func LoginRole(w Workload) string {
	if w.Role != RoleAgentOp {
		return w.Role
	}
	if w.KV != "" {
		return RoleAgentKV
	}
	return RoleAgentDB
}

// JWTMount is the auth mount of a JWT role.
func JWTMount(role string) string {
	if role == RoleAgentDB || role == RoleAgentKV {
		return AgentJWTMount
	}
	return OpsJWTMount
}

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

// ErrUnbound is returned when an agent-op JWT is requested from a signer that
// does not verify capabilities, or with claims not bound to the workload.
var ErrUnbound = errors.New("agent-op identity requires a verified capability binding")

var capIDRE = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// AgentClaims builds the claims of an agent-op JWT bound to capability capID
// for exactly w's scope: resource must be a canonical Resource naming w and op.
// exp is capped at notAfter (the capability expiry) and at now + MaxJWTTTL. It
// holds no key: only the holder of the agent mount key (brokerauth.Issuer)
// can turn the claims into a JWT OpenBao accepts.
func AgentClaims(w Workload, capID, tenantID, op, resource, iss, aud string, ttl time.Duration, now, notAfter time.Time) (map[string]any, error) {
	pw, pop, err := ParseResource(resource)
	if err != nil || w.Validate() != nil || pw != w || pop != op || !capIDRE.MatchString(capID) || notAfter.IsZero() ||
		ttl <= 0 || ttl > MaxJWTTTL {
		return nil, ErrUnbound
	}
	exp := now.Add(ttl)
	if notAfter.Before(exp) {
		exp = notAfter
	}
	if !exp.After(now) {
		return nil, ErrUnbound
	}
	rnd := make([]byte, 8)
	if _, err := rand.Read(rnd); err != nil {
		return nil, err
	}
	c := map[string]any{"iss": iss, "sub": w.Subject(), "aud": aud, "bb_role": LoginRole(w),
		"iat": now.Unix(), "nbf": now.Unix(), "exp": exp.Unix(), "jti": capID + "." + hex.EncodeToString(rnd),
		"bb_cap": capID, "bb_op": op, "bb_resource": resource, "tenant": w.Tenant, "agent": w.Agent}
	if tenantID != "" {
		c["bb_tenant_id"] = tenantID
	}
	if w.DB != "" {
		c["db"] = w.DB
	} else {
		c["kv"] = w.KV
	}
	return c, nil
}

// JWTIssuer is a minimal EdDSA (Ed25519, crypto/ed25519) JWT signer for the
// OPERATOR roles (lease-admin, rotator) on OpsJWTMount. It never signs an
// agent-op identity; its key must differ from the agent mount key.
type JWTIssuer struct {
	Key      ed25519.PrivateKey
	Issuer   string
	Audience string
	TTL      time.Duration // 0 < TTL <= MaxJWTTTL
	Now      func() time.Time
}

// Token implements IdentitySource for operator roles only.
func (j *JWTIssuer) Token(_ context.Context, w Workload, g Grant) (string, error) {
	if w.Role == RoleAgentOp || g.Cap != nil || g.Resource != "" {
		return "", ErrUnbound
	}
	if err := w.Validate(); err != nil {
		return "", err
	}
	if j.TTL <= 0 || j.TTL > MaxJWTTTL {
		return "", ErrConfig
	}
	now := time.Now
	if j.Now != nil {
		now = j.Now
	}
	t := now()
	rnd := make([]byte, 16)
	if _, err := rand.Read(rnd); err != nil {
		return "", err
	}
	return SignJWT(j.Key, map[string]any{"iss": j.Issuer, "sub": w.Subject(), "aud": j.Audience, "bb_role": w.Role,
		"iat": t.Unix(), "nbf": t.Unix(), "exp": t.Add(j.TTL).Unix(), "jti": hex.EncodeToString(rnd)})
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

// TokenRequest is the wire form of IdentitySource.Token between the broker
// and the issuer process (brokerauth.Server).
type TokenRequest struct {
	Workload Workload `json:"workload"`
	Grant    Grant    `json:"grant"`
}

// SocketIdentity is the broker's IdentitySource when the capability-verifying
// issuer runs as its own process (cmd/bbidissuer) behind a Unix socket. The
// broker holds no signing key.
type SocketIdentity struct {
	Path      string
	IssuerUID int           // the issuer process's uid; the server's peer uid must equal it (root and unset are refused)
	Timeout   time.Duration // default 10 s
}

// Token asks the issuer process for a JWT.
func (s SocketIdentity) Token(ctx context.Context, w Workload, g Grant) (string, error) {
	to := s.Timeout
	if to <= 0 {
		to = 10 * time.Second
	}
	if s.IssuerUID <= 0 {
		return "", ErrConfig
	}
	hc := &http.Client{Timeout: to, Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true,
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			c, err := (&net.Dialer{}).DialContext(ctx, "unix", s.Path)
			if err != nil {
				return nil, err
			}
			// Authenticate the server: a process that took over the socket
			// path must not receive capabilities.
			if uc, ok := c.(*net.UnixConn); !ok {
				_ = c.Close()
				return nil, ErrUnbound
			} else if uid, err := PeerUID(uc); err != nil || uid != s.IssuerUID {
				_ = c.Close()
				return nil, errors.New("secretsbroker: identity socket is not served by the issuer uid")
			}
			return c, nil
		}}}
	body, err := json.Marshal(TokenRequest{Workload: w, Grant: g})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://bbidissuer/v1/token", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	var out struct {
		JWT string `json:"jwt"`
	}
	if resp.StatusCode != http.StatusOK || json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&out) != nil || out.JWT == "" {
		return "", ErrUnbound
	}
	return out.JWT, nil
}
