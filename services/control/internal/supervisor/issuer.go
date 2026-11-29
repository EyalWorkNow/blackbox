package supervisor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"time"
)

// Store is the supervisor's persistence (PG implementation: PGSupervisor).
type Store interface {
	CreateRequest(ctx context.Context, r ApprovalRequest) error
	RegisterCapability(ctx context.Context, c *Capability, tokenSHA256 []byte, approver, keyID string) error
}

// Spec is what an agent (or the runtime on its behalf) asks for.
type Spec struct {
	Tenant      string
	Subject     string // the agent that will use the capability
	Requester   string // who asks; defaults to Subject
	Operation   Operation
	Scope       []string
	Params      map[string]string
	Constraints map[string]string
	TTL         time.Duration
	MaxUses     int
}

// ApprovalRequest is sent to the approver's device (over E2EE, out of scope here).
// The device should recompute OpDigest from the operation it displays rather
// than trust this field.
type ApprovalRequest struct {
	ID        string
	Tenant    string
	Requester string
	Subject   string
	OpDigest  string
	ExpiresAt time.Time
}

// Supervisor issues capabilities. It holds one Ed25519 issuer key per tenant and nothing else secret.
type Supervisor struct {
	ID            string // its own identity; it can never be an approver
	Keys          map[string]ed25519.PrivateKey
	Store         Store
	Approvers     ApproverKeys
	PolicyVersion int
	MaxTTL        time.Duration // ceiling for any capability; PG enforces 24 h on top
	ApprovalTTL   time.Duration
	Now           func() time.Time
}

func (s *Supervisor) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func randHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err) // crypto/rand never fails on supported platforms
	}
	return hex.EncodeToString(b)
}

func newUUID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

func (s *Supervisor) digest(sp *Spec) (string, error) {
	if sp.Requester == "" {
		sp.Requester = sp.Subject
	}
	if err := checkString("requester", sp.Requester); err != nil {
		return "", err
	}
	return OpDigest(sp.Tenant, sp.Subject, sp.Operation, sp.Scope, sp.Params, sp.Constraints, s.PolicyVersion)
}

// RequestApproval records a pending approval for the exact operation in sp.
func (s *Supervisor) RequestApproval(ctx context.Context, sp Spec) (ApprovalRequest, error) {
	d, err := s.digest(&sp)
	if err != nil {
		return ApprovalRequest{}, err
	}
	ttl := s.ApprovalTTL
	if ttl <= 0 {
		ttl = 5 * time.Minute
	}
	r := ApprovalRequest{ID: newUUID(), Tenant: sp.Tenant, Requester: sp.Requester, Subject: sp.Subject,
		OpDigest: d, ExpiresAt: s.now().Add(ttl).Truncate(time.Second)}
	return r, s.Store.CreateRequest(ctx, r)
}

// Issue signs and registers a capability. Sensitive operations need approval,
// the approver's signed token for exactly this Spec; it is embedded so every
// enforcement point re-verifies it independently of the supervisor.
func (s *Supervisor) Issue(ctx context.Context, sp Spec, approval string) (string, *Capability, error) {
	d, err := s.digest(&sp)
	if err != nil {
		return "", nil, err
	}
	key, ok := s.Keys[sp.Tenant]
	if !ok {
		return "", nil, deny("no issuer key for tenant")
	}
	if sp.MaxUses < 1 || sp.TTL <= 0 || (s.MaxTTL > 0 && sp.TTL > s.MaxTTL) {
		return "", nil, deny("ttl or max_uses out of range")
	}
	now := s.now()
	exp := now.Add(sp.TTL).Unix()
	c := &Capability{V: 1, ID: newUUID(), Tenant: sp.Tenant, Subject: sp.Subject, Operation: sp.Operation,
		Constraints: sp.Constraints, OpDigest: d, PolicyVersion: s.PolicyVersion,
		NotBefore: now.Unix(), MaxUses: sp.MaxUses, Nonce: randHex(16)}
	c.Scope, _ = canonicalScope(sp.Scope, sp.Operation.Sensitive()) // validated by digest()
	var approver, keyID string
	if sp.Operation.Sensitive() {
		if approval == "" || sp.MaxUses != 1 {
			return "", nil, deny("sensitive operation needs a single-use human approval")
		}
		a, err := verifyApproval(ctx, s.Approvers, approval, sp.Tenant, sp.Subject, d, now.Unix())
		if err != nil {
			return "", nil, err
		}
		if a.Requester != sp.Requester || a.Approver == s.ID {
			return "", nil, deny("approval requester mismatch or self-approval")
		}
		exp = min(exp, a.ExpiresAt)
		c.ApprovalRef, c.Approval, approver, keyID = a.RequestID, approval, a.Approver, a.KeyID
	}
	c.ExpiresAt = exp
	tok, err := sign(key, capPrefix, capDomain, c)
	if err != nil {
		return "", nil, err
	}
	if err := s.Store.RegisterCapability(ctx, c, tokenDigest(tok), approver, keyID); err != nil {
		return "", nil, fmt.Errorf("register capability: %w", err)
	}
	return tok, c, nil
}
