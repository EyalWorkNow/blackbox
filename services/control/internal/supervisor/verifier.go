package supervisor

import (
	"context"
	"crypto/ed25519"
	"crypto/subtle"
	"errors"
	"fmt"
	"time"
)

// ErrDenied wraps every authorization refusal; the text after it is the reason.
var ErrDenied = errors.New("supervisor: denied")

func deny(format string, a ...any) error {
	return fmt.Errorf("%w: %s", ErrDenied, fmt.Sprintf(format, a...))
}

// ApproverKeys resolves a registered, unrevoked approver key of a tenant and the
// human subject it belongs to. Registration is an admin-only path (sup.register_approver).
type ApproverKeys interface {
	ApproverKey(ctx context.Context, tenant, keyID string) (subject string, pub ed25519.PublicKey, err error)
}

// Online is the enforcement point's online check: revocation, kill switch,
// expiry on the database clock, and the atomic use-count consume.
type Online interface {
	Consume(ctx context.Context, c *Capability, tokenSHA256 []byte, resource string) error
	Deny(ctx context.Context, tenant, capID, subject, reason string) // audit only; best effort
}

// Request is what the enforcement point is about to execute. Subject is the
// caller identity the enforcement point established itself (e.g. the broker
// socket it handed that agent), never a value the agent asserts in-band.
type Request struct {
	Subject   string
	Operation Operation
	Resource  string
	Params    map[string]string
}

// Verifier is embedded in an enforcement point (sandbox broker, secrets broker,
// key release). It holds only public keys.
type Verifier struct {
	Tenant        string
	IssuerKey     ed25519.PublicKey // this tenant's supervisor issuer key
	SupervisorID  string            // the issuer's own identity: never accepted as an approver
	Approvers     ApproverKeys
	Online        Online
	PolicyVersion int
	Now           func() time.Time
}

// Verify authorises exactly one execution of req with token. It returns the
// capability (for its constraints) only after the use was consumed online.
// Every refusal wraps ErrDenied. There is no offline-only mode: if the online
// check cannot be reached, Verify fails closed.
func (v *Verifier) Verify(ctx context.Context, token string, req Request) (*Capability, error) {
	c, err := v.check(ctx, token, req)
	if err != nil {
		// Only signature-verified tokens are audited (c != nil). Unauthenticated
		// garbage is not written to the chain, so it cannot be used to flood it.
		if c != nil && v.Online != nil {
			v.Online.Deny(ctx, v.Tenant, c.ID, req.Subject, err.Error())
		}
		return nil, err
	}
	if v.Online == nil {
		return nil, deny("no online check configured")
	}
	if err := v.Online.Consume(ctx, c, tokenDigest(token), req.Resource); err != nil {
		return nil, err
	}
	return c, nil
}

func (v *Verifier) now() time.Time {
	if v.Now != nil {
		return v.Now()
	}
	return time.Now()
}

// check is the offline part. It may return a non-nil capability with an error
// (signature already verified) so the denial can be audited with its id.
func (v *Verifier) check(ctx context.Context, token string, req Request) (*Capability, error) {
	var c Capability
	if _, err := open(token, capPrefix, capDomain, v.IssuerKey, &c); err != nil {
		return nil, deny("%v", err)
	}
	now := v.now().Unix()
	switch {
	case c.V != 1:
		return &c, deny("unsupported version")
	case c.Tenant != v.Tenant:
		return &c, deny("capability is for another tenant")
	case c.Subject != req.Subject:
		return &c, deny("capability is for another subject")
	case c.Operation != req.Operation || !c.Operation.Valid():
		return &c, deny("operation mismatch")
	case c.PolicyVersion != v.PolicyVersion:
		return &c, deny("policy version changed")
	case now < c.NotBefore:
		return &c, deny("not yet valid")
	case now >= c.ExpiresAt:
		return &c, deny("expired")
	case c.MaxUses < 1:
		return &c, deny("max_uses")
	case !uuidRe.MatchString(c.ID) || !nonceRe.MatchString(c.Nonce):
		return &c, deny("bad id or nonce")
	}
	if err := checkResource(req.Resource); err != nil {
		return &c, deny("%v", err)
	}
	if !inScope(c.Scope, req.Resource) {
		return &c, deny("resource outside scope")
	}
	got, err := OpDigest(c.Tenant, req.Subject, req.Operation, c.Scope, req.Params, c.Constraints, c.PolicyVersion)
	if err != nil {
		return &c, deny("%v", err)
	}
	if subtle.ConstantTimeCompare([]byte(got), []byte(c.OpDigest)) != 1 {
		return &c, deny("operation digest mismatch (parameters changed)")
	}
	if c.Operation.Sensitive() {
		if c.MaxUses != 1 || c.Approval == "" {
			return &c, deny("sensitive operation without a single-use approval")
		}
		if v.SupervisorID == "" {
			return &c, deny("verifier has no SupervisorID configured")
		}
		a, err := verifyApproval(ctx, v.Approvers, c.Approval, c.Tenant, c.Subject, c.OpDigest, now)
		if err != nil {
			return &c, err
		}
		if a.Approver == v.SupervisorID {
			return &c, deny("the supervisor cannot be an approver")
		}
		if a.RequestID != c.ApprovalRef || c.ExpiresAt > a.ExpiresAt {
			return &c, deny("capability outlives or does not match its approval")
		}
	}
	return &c, nil
}

// verifyApproval checks an approver's token against the registry and the exact
// operation it must authorise. Used by the issuer and by every enforcement point.
func verifyApproval(ctx context.Context, keys ApproverKeys, token, tenant, subject, digest string, now int64) (*Approval, error) {
	if keys == nil {
		return nil, deny("no approver registry")
	}
	peek, err := peekApproval(token)
	if err != nil || !keyIDRe.MatchString(peek.KeyID) {
		return nil, deny("malformed approval")
	}
	who, pub, err := keys.ApproverKey(ctx, tenant, peek.KeyID)
	if err != nil {
		return nil, deny("approver key: %v", err)
	}
	var a Approval
	if _, err := open(token, approvalPrefix, approvalDomain, pub, &a); err != nil {
		return nil, deny("approval: %v", err)
	}
	switch {
	case a.V != 1 || !uuidRe.MatchString(a.RequestID):
		return nil, deny("approval: bad version or request id")
	case a.Tenant != tenant:
		return nil, deny("approval is for another tenant")
	case a.KeyID != peek.KeyID || a.Approver != who:
		return nil, deny("approval signer is not the registered approver")
	case a.Subject != subject:
		return nil, deny("approval is for another subject")
	case subtle.ConstantTimeCompare([]byte(a.OpDigest), []byte(digest)) != 1:
		return nil, deny("approval is for a different operation (parameters changed)")
	case a.Approver == a.Requester || a.Approver == a.Subject:
		return nil, deny("approver must differ from the requester")
	case now < a.NotBefore || now >= a.ExpiresAt:
		return nil, deny("approval expired or not yet valid")
	}
	return &a, nil
}
