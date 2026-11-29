// Package supervisor is the BLACKBOX Security Supervisor core (POLICY track,
// ADR 0009): signed, scoped, expiring, single-namespace capabilities; human
// approvals bound to an exact operation digest; revocation, kill switch and a
// hash-chained audit log in PostgreSQL (schema sup, migration 0200).
//
// Trust split:
//   - Supervisor (issuer): holds per-tenant Ed25519 issuer keys only. It has no
//     approver key, no data key, no secret, no bb.* table access, no superuser.
//   - Approver device: holds the approver key and signs Approval tokens.
//   - Enforcement point (Verifier): verifies offline with the tenant's issuer
//     public key and the approver registry, then consumes online in PostgreSQL.
//
// Crypto: crypto/ed25519 and crypto/sha256 from the Go standard library only.
package supervisor

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Operation is the closed operation vocabulary. Anything else is refused.
type Operation string

// sensitive operations need a human approval bound to the exact operation digest
// (directive §8). The list is compiled in on both the issuer and verifier side,
// so a supervisor cannot mint a sensitive capability without one.
var operations = map[Operation]bool{
	"fs.read":                 false,
	"fs.write":                false,
	"net.connect":             false,
	"secret.use":              false, // brokered use: the secret is injected, never handed over
	"fs.delete":               true,
	"secret.disclose":         true,
	"key.release":             true,
	"perm.change":             true,
	"share.external":          true,
	"deploy.prod":             true,
	"system.setting":          true,
	"file.transfer.sensitive": true,
	"payment":                 true,
	"software.install":        true,
	"mode.unrestricted":       true,
}

// Valid reports whether op is in the closed vocabulary.
func (op Operation) Valid() bool { _, ok := operations[op]; return ok }

// Sensitive reports whether op needs a bound human approval.
func (op Operation) Sensitive() bool { return operations[op] }

// Capability is the signed payload. Field order is fixed; the signature covers
// the exact transmitted bytes, so no re-canonicalisation is needed to verify it.
type Capability struct {
	V             int               `json:"v"`
	ID            string            `json:"id"`     // random UUID, primary key of sup.capabilities
	Tenant        string            `json:"tenant"` // canonical lowercase UUID
	Subject       string            `json:"sub"`    // agent / workload identity
	Operation     Operation         `json:"op"`
	Scope         []string          `json:"scope"` // exact ids, or prefixes ending in "/"
	Constraints   map[string]string `json:"constraints,omitempty"`
	OpDigest      string            `json:"op_digest"` // hex SHA-256, see OpDigest
	PolicyVersion int               `json:"policy_version"`
	NotBefore     int64             `json:"nbf"` // unix seconds
	ExpiresAt     int64             `json:"exp"`
	MaxUses       int               `json:"max_uses"`
	ApprovalRef   string            `json:"approval_ref,omitempty"` // approval request id
	Approval      string            `json:"approval,omitempty"`     // the approver's signed token, re-verified by every enforcement point
	Nonce         string            `json:"nonce"`                  // 128-bit random hex, UNIQUE in PG
}

// Approval is signed by a registered approver key (a human's device), never by the supervisor.
type Approval struct {
	V         int    `json:"v"`
	RequestID string `json:"request_id"`
	Tenant    string `json:"tenant"`
	Requester string `json:"requester"`
	Subject   string `json:"sub"`
	OpDigest  string `json:"op_digest"`
	Approver  string `json:"approver"` // OIDC "issuer#subject" of the human
	KeyID     string `json:"key_id"`
	NotBefore int64  `json:"nbf"`
	ExpiresAt int64  `json:"exp"`
}

const (
	capPrefix      = "bbcap1."
	approvalPrefix = "bbapr1."
	capDomain      = "blackbox capability v1\x00"
	approvalDomain = "blackbox approval v1\x00"
	opDomain       = "blackbox operation digest v1"
	maxTokenBytes  = 16 << 10
	maxScope       = 64
	maxField       = 512
)

var (
	ErrMalformed = errors.New("supervisor: malformed token")
	ErrSignature = errors.New("supervisor: bad signature")

	uuidRe  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	nonceRe = regexp.MustCompile(`^[0-9a-f]{32}$`)
	keyIDRe = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	b64     = base64.RawURLEncoding
)

// checkText refuses invalid UTF-8 (the JSON encoder would replace it, making
// distinct inputs collide) and control/format characters (Cc, Cf: NUL, bidi
// overrides and isolates, zero-width characters), which could make what an
// approver is shown differ from what is executed. No normalisation is applied:
// the digest stays over the exact bytes.
func checkText(s string) bool {
	if len(s) > maxField || !utf8.ValidString(s) {
		return false
	}
	for _, r := range s {
		if unicode.Is(unicode.Cc, r) || unicode.Is(unicode.Cf, r) {
			return false
		}
	}
	return true
}

func checkString(name, s string) error {
	if s == "" || !checkText(s) {
		return fmt.Errorf("supervisor: invalid %s", name)
	}
	return nil
}

// checkResource refuses ids that a naive prefix match could escape from ("..", ".").
func checkResource(r string) error {
	if err := checkString("resource", r); err != nil {
		return err
	}
	for _, seg := range strings.Split(r, "/") {
		if seg == "." || seg == ".." {
			return errors.New("supervisor: resource has a dot segment")
		}
	}
	return nil
}

// canonicalScope validates and sorts a scope. Sensitive operations accept exact ids only.
func canonicalScope(scope []string, exactOnly bool) ([]string, error) {
	if len(scope) == 0 || len(scope) > maxScope {
		return nil, errors.New("supervisor: scope must have 1..64 entries")
	}
	out := append([]string(nil), scope...)
	sort.Strings(out)
	for i, s := range out {
		if err := checkResource(s); err != nil {
			return nil, err
		}
		if exactOnly && strings.HasSuffix(s, "/") {
			return nil, errors.New("supervisor: sensitive operations need exact resource ids, not prefixes")
		}
		if i > 0 && out[i-1] == s {
			return nil, errors.New("supervisor: duplicate scope entry")
		}
	}
	return out, nil
}

func checkMap(name string, m map[string]string) error {
	if len(m) > 64 {
		return fmt.Errorf("supervisor: too many %s", name)
	}
	for k, v := range m {
		if err := checkString(name+" key", k); err != nil {
			return err
		}
		if !checkText(v) {
			return fmt.Errorf("supervisor: invalid %s value", name)
		}
	}
	return nil
}

// OpDigest is SHA-256 over a canonical JSON encoding of everything an approval
// binds: tenant, subject, operation, sorted scope, exact params, constraints and
// policy version. Go's encoder sorts map keys; invalid UTF-8 is refused first
// (the encoder would otherwise replace it and make distinct inputs collide).
func OpDigest(tenant, subject string, op Operation, scope []string, params, constraints map[string]string, policyVersion int) (string, error) {
	if !uuidRe.MatchString(tenant) {
		return "", errors.New("supervisor: tenant must be a canonical lowercase UUID")
	}
	if err := checkString("subject", subject); err != nil {
		return "", err
	}
	if !op.Valid() {
		return "", fmt.Errorf("supervisor: unknown operation %q", op)
	}
	sc, err := canonicalScope(scope, op.Sensitive())
	if err != nil {
		return "", err
	}
	if err := errors.Join(checkMap("param", params), checkMap("constraint", constraints)); err != nil {
		return "", err
	}
	if params == nil {
		params = map[string]string{}
	}
	if constraints == nil {
		constraints = map[string]string{}
	}
	b, err := json.Marshal(struct {
		D  string            `json:"d"`
		T  string            `json:"t"`
		S  string            `json:"s"`
		O  Operation         `json:"o"`
		Sc []string          `json:"sc"`
		P  map[string]string `json:"p"`
		C  map[string]string `json:"c"`
		PV int               `json:"pv"`
	}{opDomain, tenant, subject, op, sc, params, constraints, policyVersion})
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func sign(priv ed25519.PrivateKey, prefix, domain string, v any) (string, error) {
	payload, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	sig := ed25519.Sign(priv, append([]byte(domain), payload...))
	return prefix + b64.EncodeToString(payload) + "." + b64.EncodeToString(sig), nil
}

// open checks the signature over the exact payload bytes, then decodes strictly
// (unknown fields and trailing data are refused). It returns the payload bytes.
func open(token, prefix, domain string, pub ed25519.PublicKey, dst any) ([]byte, error) {
	if len(token) > maxTokenBytes || !strings.HasPrefix(token, prefix) {
		return nil, ErrMalformed
	}
	p, s, ok := strings.Cut(strings.TrimPrefix(token, prefix), ".")
	if !ok {
		return nil, ErrMalformed
	}
	payload, err1 := b64.DecodeString(p)
	sig, err2 := b64.DecodeString(s)
	if err1 != nil || err2 != nil || len(sig) != ed25519.SignatureSize {
		return nil, ErrMalformed
	}
	if len(pub) != ed25519.PublicKeySize || !ed25519.Verify(pub, append([]byte(domain), payload...), sig) {
		return nil, ErrSignature
	}
	dec := json.NewDecoder(bytes.NewReader(payload))
	dec.DisallowUnknownFields()
	if err := dec.Decode(dst); err != nil {
		return nil, ErrMalformed
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, ErrMalformed
	}
	// Only the canonical encoding is accepted. encoding/json matches keys case-
	// insensitively and lets the last duplicate win; the database reads exact
	// keys. Requiring re-encoding to reproduce the bytes makes both views equal.
	if again, err := json.Marshal(dst); err != nil || !bytes.Equal(again, payload) {
		return nil, ErrMalformed
	}
	return payload, nil
}

// SignApproval is what an approver device does (prototype: Ed25519 software key;
// production devices use hardware keys per the E2EE design — open item).
func SignApproval(priv ed25519.PrivateKey, a Approval) (string, error) {
	return sign(priv, approvalPrefix, approvalDomain, a)
}

// peekApproval decodes an approval WITHOUT verifying it, only to find its key id.
func peekApproval(token string) (Approval, error) {
	var a Approval
	p, _, ok := strings.Cut(strings.TrimPrefix(token, approvalPrefix), ".")
	if !ok || !strings.HasPrefix(token, approvalPrefix) {
		return a, ErrMalformed
	}
	raw, err := b64.DecodeString(p)
	if err != nil || json.Unmarshal(raw, &a) != nil {
		return a, ErrMalformed
	}
	return a, nil
}

// tokenDigest is what PG stores per capability: SHA-256 of the whole token.
func tokenDigest(token string) []byte { s := sha256.Sum256([]byte(token)); return s[:] }

// inScope: exact match, or a prefix entry ending in "/".
func inScope(scope []string, resource string) bool {
	for _, s := range scope {
		if s == resource || (strings.HasSuffix(s, "/") && strings.HasPrefix(resource, s)) {
			return true
		}
	}
	return false
}
