// Package vaultproto is a VAULT-track prototype of the Secrets Broker
// (docs/security/secrets-architecture.md). It is NOT production code.
//
// The broker performs a brokered action (OpenBao Transit sign) on behalf of an
// agent. The agent never receives the key, the OpenBao token or the AppRole
// secret-id. Every request must carry a capability signed by the approval
// service and bound to tenant, agent, session, task, action, target, parameter
// hash, policy version, nonce, expiry and use count.
package vaultproto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Capability is the authorization the approval service grants for exactly one
// brokered action. Field order is fixed so that the canonical encoding is
// stable (encoding/json emits struct fields in declaration order).
type Capability struct {
	Version       int    `json:"v"`
	Tenant        string `json:"tenant"`
	Agent         string `json:"agent"`
	Session       string `json:"session"`
	Task          string `json:"task"`
	Action        string `json:"action"`
	Target        string `json:"target"`
	ParamsSHA256  string `json:"params_sha256"`
	PolicyVersion int64  `json:"policy_version"`
	Nonce         string `json:"nonce"`
	NotAfter      int64  `json:"not_after"`
	MaxUses       int    `json:"max_uses"`
}

// Canonical returns the bytes that are signed.
func (c Capability) Canonical() []byte {
	b, _ := json.Marshal(c) // a struct of strings and ints cannot fail
	return append([]byte("blackbox.secrets-broker.capability.v1\x00"), b...)
}

// SignedCapability is what an agent presents.
type SignedCapability struct {
	Capability Capability `json:"capability"`
	Signature  string     `json:"sig"` // base64 Ed25519 over Canonical()
}

// Sign is used by the (test) approval service.
func Sign(priv ed25519.PrivateKey, c Capability) SignedCapability {
	return SignedCapability{Capability: c, Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, c.Canonical()))}
}

// ParamsHash binds the exact payload to the capability.
func ParamsHash(action, target string, input []byte) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00", action, target)
	h.Write(input)
	return hex.EncodeToString(h.Sum(nil))
}

// AgentBinding is the broker's server-side registry entry for an agent. The
// tenant, namespace and allowed targets come from here, never from the request.
type AgentBinding struct {
	Tenant    string
	Namespace string
	RoleID    string
	SecretID  string // held by the broker only
	Targets   map[string]bool
}

// Request is the agent's call to the broker.
type Request struct {
	Cap   SignedCapability `json:"cap"`
	Input []byte           `json:"input"` // payload to sign (base64 in JSON)
}

// Response contains only the result of the action.
type Response struct {
	Signature string `json:"signature,omitempty"`
	Error     string `json:"error,omitempty"`
}

// Denial reasons (public, fixed strings; no secret or internal detail).
var (
	ErrBadSignature  = errors.New("capability signature invalid")
	ErrWrongAgent    = errors.New("capability not issued to this agent")
	ErrWrongTenant   = errors.New("capability tenant does not match agent")
	ErrUnknownAction = errors.New("action not brokered")
	ErrTargetDenied  = errors.New("target not assigned to agent")
	ErrParams        = errors.New("parameters differ from approved parameters")
	ErrPolicyVersion = errors.New("policy version changed since approval")
	ErrExpired       = errors.New("capability expired")
	ErrReplay        = errors.New("capability use count exhausted")
	ErrRevoked       = errors.New("agent revoked")
	ErrBackend       = errors.New("backend refused")
)

// Broker is the Secrets Broker prototype.
type Broker struct {
	Addr        string // OpenBao address
	ApprovalKey ed25519.PublicKey
	HTTP        *http.Client
	Log         *slog.Logger
	Now         func() time.Time

	mu            sync.Mutex
	agents        map[string]AgentBinding
	policyVersion map[string]int64 // tenant -> current policy version
	uses          map[string]int   // nonce -> uses
	revoked       map[string]bool
	tokens        map[string][]string // agent -> token accessors issued
	redact        []string            // exact values that must never be emitted
}

// NewBroker creates a broker. log output is passed through the redactor.
func NewBroker(addr string, approvalKey ed25519.PublicKey, logOut io.Writer) *Broker {
	b := &Broker{
		Addr: addr, ApprovalKey: approvalKey, HTTP: &http.Client{Timeout: 10 * time.Second}, Now: time.Now,
		agents: map[string]AgentBinding{}, policyVersion: map[string]int64{}, uses: map[string]int{},
		revoked: map[string]bool{}, tokens: map[string][]string{},
	}
	b.Log = slog.New(slog.NewJSONHandler(&redactingWriter{b: b, w: logOut}, nil))
	return b
}

// Register adds an agent binding. The secret-id is added to the redaction set.
func (b *Broker) Register(agent string, ab AgentBinding) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.agents[agent] = ab
	b.redact = append(b.redact, ab.SecretID, ab.RoleID)
}

// AddRedaction registers extra exact values (e.g. canaries) to scrub.
func (b *Broker) AddRedaction(v string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.redact = append(b.redact, v)
}

// SetPolicyVersion sets the tenant's current policy version.
func (b *Broker) SetPolicyVersion(tenant string, v int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.policyVersion[tenant] = v
}

// Accessors returns token accessors issued for agent (accessors are not
// credentials; they allow revocation only by a holder of revoke-accessor).
func (b *Broker) Accessors(agent string) []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.tokens[agent]...)
}

// MarkRevoked blocks the agent at the broker (kill switch, local layer).
func (b *Broker) MarkRevoked(agent string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.revoked[agent] = true
}

// Handler returns the endpoint for one agent. In the target architecture the
// supervisor hands each agent its own channel (Unix socket / named pipe) and
// the broker learns the caller from the OS peer credentials, so the channel
// identity is not something the agent can choose. Here the agent id is fixed
// per handler to model that.
func (b *Broker) Handler(channelAgent string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req Request
		dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 64<<10))
		dec.DisallowUnknownFields()
		w.Header().Set("Content-Type", "application/json")
		if err := dec.Decode(&req); err != nil {
			w.WriteHeader(http.StatusBadRequest)
			_ = json.NewEncoder(w).Encode(Response{Error: "bad request"})
			return
		}
		sig, err := b.Do(r.Context(), channelAgent, req)
		if err != nil {
			w.WriteHeader(http.StatusForbidden)
			_ = json.NewEncoder(w).Encode(Response{Error: err.Error()})
			return
		}
		_ = json.NewEncoder(w).Encode(Response{Signature: sig})
	})
}

// Do authorizes and performs the brokered action.
func (b *Broker) Do(ctx context.Context, channelAgent string, req Request) (string, error) {
	c := req.Cap.Capability
	deny := func(err error) (string, error) {
		b.Log.Info("broker.decision", "decision", "deny", "reason", err.Error(), "agent", channelAgent,
			"session", c.Session, "task", c.Task, "action", c.Action, "target", c.Target, "policy_version", c.PolicyVersion)
		return "", err
	}
	sig, err := base64.StdEncoding.DecodeString(req.Cap.Signature)
	if err != nil || !ed25519.Verify(b.ApprovalKey, c.Canonical(), sig) {
		return deny(ErrBadSignature)
	}
	if c.Agent != channelAgent {
		return deny(ErrWrongAgent)
	}
	b.mu.Lock()
	ab, ok := b.agents[channelAgent]
	revoked := b.revoked[channelAgent]
	pv := b.policyVersion[ab.Tenant]
	b.mu.Unlock()
	switch {
	case !ok || revoked:
		return deny(ErrRevoked)
	case c.Tenant != ab.Tenant:
		return deny(ErrWrongTenant)
	case c.Action != "transit.sign":
		return deny(ErrUnknownAction)
	case !ab.Targets[c.Target]:
		return deny(ErrTargetDenied)
	case c.ParamsSHA256 != ParamsHash(c.Action, c.Target, req.Input):
		return deny(ErrParams)
	case c.PolicyVersion != pv:
		return deny(ErrPolicyVersion)
	case b.Now().Unix() > c.NotAfter:
		return deny(ErrExpired)
	}
	// Use count is consumed before the backend call: a failed backend call
	// does not refund it (fail closed against retry-based replay).
	b.mu.Lock()
	if c.MaxUses < 1 || b.uses[c.Nonce] >= c.MaxUses {
		b.mu.Unlock()
		return deny(ErrReplay)
	}
	b.uses[c.Nonce]++
	b.mu.Unlock()

	// Act AS THE AGENT'S OWN IDENTITY, in the agent's namespace from the
	// registry. The broker has no identity of its own that could sign, so
	// OpenBao's ACL is a second, independent check (confused-deputy guard).
	tok, accessor, err := b.login(ctx, ab)
	if err != nil {
		return deny(ErrBackend)
	}
	b.mu.Lock()
	b.tokens[channelAgent] = append(b.tokens[channelAgent], accessor)
	b.redact = append(b.redact, tok)
	b.mu.Unlock()
	defer b.revokeSelf(ab.Namespace, tok) // single-purpose token

	var out struct {
		Data struct {
			Signature string `json:"signature"`
		} `json:"data"`
	}
	body := map[string]string{"input": base64.StdEncoding.EncodeToString(req.Input)}
	if code, err := b.call(ctx, http.MethodPost, ab.Namespace, tok, "transit/sign/"+c.Target, body, &out); err != nil || code != 200 {
		return deny(ErrBackend)
	}
	b.Log.Info("broker.decision", "decision", "allow", "agent", channelAgent, "session", c.Session, "task", c.Task,
		"action", c.Action, "target", c.Target, "policy_version", c.PolicyVersion, "params_sha256", c.ParamsSHA256)
	return out.Data.Signature, nil
}

func (b *Broker) login(ctx context.Context, ab AgentBinding) (token, accessor string, err error) {
	var out struct {
		Auth struct {
			ClientToken string `json:"client_token"`
			Accessor    string `json:"accessor"`
		} `json:"auth"`
	}
	code, err := b.call(ctx, http.MethodPost, ab.Namespace, "", "auth/approle/login",
		map[string]string{"role_id": ab.RoleID, "secret_id": ab.SecretID}, &out)
	if err != nil || code != 200 || out.Auth.ClientToken == "" {
		return "", "", ErrBackend
	}
	return out.Auth.ClientToken, out.Auth.Accessor, nil
}

func (b *Broker) revokeSelf(ns, tok string) {
	_, _ = b.call(context.Background(), http.MethodPost, ns, tok, "auth/token/revoke-self", nil, nil)
}

func (b *Broker) call(ctx context.Context, method, ns, tok, path string, in, out any) (int, error) {
	return Call(ctx, b.HTTP, b.Addr, method, ns, tok, path, in, out)
}

// Call is a minimal OpenBao HTTP client (no SDK dependency for the prototype).
func Call(ctx context.Context, hc *http.Client, addr, method, ns, tok, path string, in, out any) (int, error) {
	var rd io.Reader
	if in != nil {
		bs, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(bs)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(addr, "/")+"/v1/"+path, rd)
	if err != nil {
		return 0, err
	}
	if tok != "" {
		req.Header.Set("X-Vault-Token", tok)
	}
	if ns != "" {
		req.Header.Set("X-Vault-Namespace", ns)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	bs, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if out != nil && len(bs) > 0 && resp.StatusCode < 300 {
		if err := json.Unmarshal(bs, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// redactingWriter scrubs every registered secret value and anything shaped
// like an OpenBao service token before bytes reach the log sink.
type redactingWriter struct {
	b *Broker
	w io.Writer
}

func (rw *redactingWriter) Write(p []byte) (int, error) {
	rw.b.mu.Lock()
	vals := append([]string(nil), rw.b.redact...)
	rw.b.mu.Unlock()
	s := string(p)
	for _, v := range vals {
		if len(v) >= 8 {
			s = strings.ReplaceAll(s, v, "[REDACTED]")
		}
	}
	s = RedactTokenShapes(s)
	if _, err := io.WriteString(rw.w, s); err != nil {
		return 0, err
	}
	return len(p), nil
}

// RedactTokenShapes replaces OpenBao/Vault token-shaped substrings
// ("s." / "hvs." / "hvb." / "b." followed by 20+ token characters).
func RedactTokenShapes(s string) string {
	var out strings.Builder
	i := 0
	for i < len(s) {
		matched := false
		for _, p := range []string{"hvs.", "hvb.", "s.", "b."} {
			if strings.HasPrefix(s[i:], p) && (i == 0 || !isTokChar(s[i-1])) {
				j := i + len(p)
				for j < len(s) && (isTokChar(s[j]) || s[j] == '.') {
					j++
				}
				if j-i-len(p) >= 20 {
					out.WriteString("[REDACTED-TOKEN]")
					i = j
					matched = true
				}
				break
			}
		}
		if !matched {
			out.WriteByte(s[i])
			i++
		}
	}
	return out.String()
}

func isTokChar(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '_' || c == '-'
}
