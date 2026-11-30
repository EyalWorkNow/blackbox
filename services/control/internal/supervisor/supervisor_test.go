package supervisor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"
)

const (
	tenantA = "11111111-1111-4111-8111-111111111111"
	tenantB = "22222222-2222-4222-8222-222222222222"
	agent   = "agent:7f0c"
	human   = "https://idp.test#alice"
	other   = "https://idp.test#bob"
)

func key(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey) {
	t.Helper()
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub, priv
}

type regKey struct {
	sub string
	pub ed25519.PublicKey
}

// memApprovers is the in-memory approver registry (PG version: sup.approver_keys).
type memApprovers map[string]regKey // tenant/keyID

func (m memApprovers) ApproverKey(_ context.Context, tenant, keyID string) (string, ed25519.PublicKey, error) {
	k, ok := m[tenant+"/"+keyID]
	if !ok {
		return "", nil, errors.New("unknown approver key")
	}
	return k.sub, k.pub, nil
}

// memOnline counts uses (PG version: sup.consume).
type memOnline struct {
	uses   map[string]int
	denied []string
}

func (m *memOnline) Consume(_ context.Context, c *Capability, _ []byte, _ string) error {
	if m.uses[c.ID] >= c.MaxUses {
		return deny("already used (replay)")
	}
	m.uses[c.ID]++
	return nil
}
func (m *memOnline) Deny(_ context.Context, _, _, _, reason string) {
	m.denied = append(m.denied, reason)
}

type memStore struct{ reqs []ApprovalRequest }

func (m *memStore) CreateRequest(_ context.Context, r ApprovalRequest) error {
	m.reqs = append(m.reqs, r)
	return nil
}
func (m *memStore) RegisterCapability(context.Context, string) error { return nil }

type env struct {
	sup       *Supervisor
	verA      *Verifier
	issuerA   ed25519.PrivateKey
	approverK ed25519.PrivateKey // alice's device
	agentK    ed25519.PrivateKey // a key registered to the agent's own subject (self-approval attempt)
	online    *memOnline
	now       time.Time
}

func newEnv(t *testing.T) *env {
	pubA, privA := key(t)
	_, privB := key(t)
	apPub, apPriv := key(t)
	agPub, agPriv := key(t)
	reg := memApprovers{
		tenantA + "/alice-phone": {human, apPub},
		tenantA + "/agent-key":   {agent, agPub}, // misconfiguration the checks must survive
		tenantA + "/sup-key":     {"supervisor:main", agPub},
	}
	e := &env{issuerA: privA, approverK: apPriv, agentK: agPriv, online: &memOnline{uses: map[string]int{}}, now: time.Unix(1_800_000_000, 0)}
	clock := func() time.Time { return e.now }
	e.sup = &Supervisor{ID: "supervisor:main", Keys: map[string]ed25519.PrivateKey{tenantA: privA, tenantB: privB},
		Store: &memStore{}, Approvers: reg, PolicyVersion: 3, MaxTTL: time.Hour, Now: clock}
	e.verA = &Verifier{Tenant: tenantA, IssuerKey: pubA, SupervisorID: "supervisor:main", Approvers: reg, Online: e.online, PolicyVersion: 3, Now: clock}
	return e
}

func readSpec() Spec {
	return Spec{Tenant: tenantA, Subject: agent, Operation: "fs.read", Scope: []string{"fs:/work/proj/"}, TTL: time.Minute, MaxUses: 5}
}

func deleteSpec() Spec {
	return Spec{Tenant: tenantA, Subject: agent, Operation: "fs.delete", Scope: []string{"fs:/work/proj/old.txt"},
		Params: map[string]string{"recursive": "false"}, TTL: time.Minute, MaxUses: 1}
}

// approve plays the human's device: it recomputes the digest from what it shows.
func (e *env) approve(t *testing.T, priv ed25519.PrivateKey, keyID, approver string, sp Spec, req ApprovalRequest) string {
	t.Helper()
	d, err := OpDigest(sp.Tenant, sp.Subject, sp.Operation, sp.Scope, sp.Params, sp.Constraints, 3)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := SignApproval(priv, Approval{V: 1, RequestID: req.ID, Tenant: sp.Tenant, Requester: req.Requester, Subject: sp.Subject,
		OpDigest: d, Approver: approver, KeyID: keyID, NotBefore: e.now.Unix(), ExpiresAt: e.now.Add(2 * time.Minute).Unix()})
	if err != nil {
		t.Fatal(err)
	}
	return tok
}

func (e *env) approvedDelete(t *testing.T) (string, Spec) {
	t.Helper()
	sp := deleteSpec()
	req, err := e.sup.RequestApproval(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	a := e.approve(t, e.approverK, "alice-phone", human, sp, req)
	tok, _, err := e.sup.Issue(context.Background(), sp, a)
	if err != nil {
		t.Fatal(err)
	}
	return tok, sp
}

func mustDeny(t *testing.T, err error, want string) {
	t.Helper()
	if !errors.Is(err, ErrDenied) {
		t.Fatalf("want ErrDenied (%s), got %v", want, err)
	}
	if want != "" && !strings.Contains(err.Error(), want) {
		t.Fatalf("want %q in %v", want, err)
	}
}

var ctx = context.Background()

func TestHappyPathAndScope(t *testing.T) {
	e := newEnv(t)
	tok, _, err := e.sup.Issue(ctx, readSpec(), "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := e.verA.Verify(ctx, tok, Request{Subject: agent, Operation: "fs.read", Resource: "fs:/work/proj/a/b.go"}); err != nil {
		t.Fatal(err)
	}
	for name, res := range map[string]string{
		"sibling prefix":  "fs:/work/project-secret/x", // "fs:/work/proj/" must not match "fs:/work/project…"
		"parent":          "fs:/work/",
		"dot-dot escape":  "fs:/work/proj/../../etc/passwd",
		"dot segment":     "fs:/work/proj/./x",
		"other tree":      "secret:db/prod",
		"NUL":             "fs:/work/proj/a\x00b",
		"empty":           "",
		"exact as prefix": "fs:/work/proj",
	} {
		_, err := e.verA.Verify(ctx, tok, Request{Subject: agent, Operation: "fs.read", Resource: res})
		if !errors.Is(err, ErrDenied) {
			t.Errorf("%s: %q allowed", name, res)
		}
	}
}

func TestForgedAndWidenedCapabilities(t *testing.T) {
	e := newEnv(t)
	tok, c, err := e.sup.Issue(ctx, readSpec(), "")
	if err != nil {
		t.Fatal(err)
	}
	req := Request{Subject: agent, Operation: "fs.read", Resource: "fs:/etc/passwd"}

	// 1. Agent edits the payload to widen the scope; keeps the old signature.
	w := *c
	w.Scope = []string{"fs:/"}
	payload, _ := json.Marshal(w)
	sig := strings.Split(tok, ".")[2]
	_, err = e.verA.Verify(ctx, capPrefix+b64.EncodeToString(payload)+"."+sig, req)
	mustDeny(t, err, "bad signature")

	// 2. Agent signs its own widened capability with a key it made.
	_, agentPriv := key(t)
	forged, _ := sign(agentPriv, capPrefix, capDomain, w)
	_, err = e.verA.Verify(ctx, forged, req)
	mustDeny(t, err, "bad signature")

	// 3. Tenant B's issuer key does not verify at tenant A's enforcement point.
	tokB, _, err := e.sup.Issue(ctx, Spec{Tenant: tenantB, Subject: agent, Operation: "fs.read", Scope: []string{"fs:/"}, TTL: time.Minute, MaxUses: 1}, "")
	if err != nil {
		t.Fatal(err)
	}
	_, err = e.verA.Verify(ctx, tokB, req)
	mustDeny(t, err, "bad signature")

	// 4. Tenant A key, but the payload says tenant B (cross-tenant replay of a correctly signed token).
	cb := *c
	cb.Tenant = tenantB
	tb, _ := sign(e.issuerA, capPrefix, capDomain, cb)
	_, err = e.verA.Verify(ctx, tb, Request{Subject: agent, Operation: "fs.read", Resource: "fs:/work/proj/x"})
	mustDeny(t, err, "another tenant")

	// 5. Unknown field, trailing garbage and truncated token are malformed even when signed.
	raw, _ := json.Marshal(c)
	extra := append(raw[:len(raw)-1:len(raw)-1], []byte(`,"admin":true}`)...)
	for _, p := range [][]byte{extra, append(append([]byte{}, raw...), []byte(` {}`)...)} {
		s := ed25519.Sign(e.issuerA, append([]byte(capDomain), p...))
		_, err = e.verA.Verify(ctx, capPrefix+b64.EncodeToString(p)+"."+b64.EncodeToString(s), Request{Subject: agent, Operation: "fs.read", Resource: "fs:/work/proj/x"})
		mustDeny(t, err, "malformed")
	}
	_, err = e.verA.Verify(ctx, tok[:len(tok)-3], req)
	mustDeny(t, err, "")
	if len(e.online.denied) == 0 {
		t.Fatal("offline denials of signed tokens were not reported for audit")
	}
	// Unauthenticated garbage is never sent to the audit chain (flooding / DoS).
	before := len(e.online.denied)
	for _, junk := range []string{"", "bbcap1.x.y", forged, capPrefix + "AAAA.AAAA"} {
		_, _ = e.verA.Verify(ctx, junk, req)
	}
	if len(e.online.denied) != before {
		t.Fatalf("unauthenticated tokens were audited: %v", e.online.denied[before:])
	}
	// Non-canonical encodings of a correctly signed payload: a case-variant
	// duplicate key ("OP" also maps to Operation in encoding/json, not in SQL),
	// and whitespace.
	raw2, _ := json.Marshal(c)
	dup := append(raw2[:len(raw2)-1:len(raw2)-1], []byte(`,"OP":"fs.delete"}`)...)
	ws := append([]byte(" "), raw2...)
	for _, p := range [][]byte{dup, ws} {
		sg := ed25519.Sign(e.issuerA, append([]byte(capDomain), p...))
		_, err = e.verA.Verify(ctx, capPrefix+b64.EncodeToString(p)+"."+b64.EncodeToString(sg), Request{Subject: agent, Operation: "fs.delete", Resource: "fs:/work/proj/x"})
		mustDeny(t, err, "malformed")
	}
}

func TestBindingSubjectOperationParamsPolicyTime(t *testing.T) {
	e := newEnv(t)
	sp := readSpec()
	sp.Params = map[string]string{"max_bytes": "4096"}
	tok, _, err := e.sup.Issue(ctx, sp, "")
	if err != nil {
		t.Fatal(err)
	}
	ok := Request{Subject: agent, Operation: "fs.read", Resource: "fs:/work/proj/x", Params: map[string]string{"max_bytes": "4096"}}
	cases := map[string]func(r *Request, v *Verifier){
		"another agent":          func(r *Request, _ *Verifier) { r.Subject = "agent:other" },
		"another operation":      func(r *Request, _ *Verifier) { r.Operation = "fs.write" },
		"param changed":          func(r *Request, _ *Verifier) { r.Params = map[string]string{"max_bytes": "999999"} },
		"param added":            func(r *Request, _ *Verifier) { r.Params = map[string]string{"max_bytes": "4096", "follow": "1"} },
		"policy version bumped":  func(_ *Request, v *Verifier) { v.PolicyVersion = 4 },
		"after expiry":           func(_ *Request, v *Verifier) { v.Now = func() time.Time { return e.now.Add(time.Minute) } },
		"before not_before":      func(_ *Request, v *Verifier) { v.Now = func() time.Time { return e.now.Add(-time.Second) } },
		"verifier of tenant B":   func(_ *Request, v *Verifier) { v.Tenant = tenantB },
		"unknown operation name": func(r *Request, _ *Verifier) { r.Operation = "fs.READ" },
	}
	for name, mut := range cases {
		r, v := ok, *e.verA
		mut(&r, &v)
		if _, err := v.Verify(ctx, tok, r); !errors.Is(err, ErrDenied) {
			t.Errorf("%s: allowed (%v)", name, err)
		}
	}
	if _, err := e.verA.Verify(ctx, tok, ok); err != nil {
		t.Fatalf("unchanged request must pass: %v", err)
	}
}

func TestApprovalBinding(t *testing.T) {
	e := newEnv(t)
	tok, sp := e.approvedDelete(t)
	r := Request{Subject: agent, Operation: "fs.delete", Resource: sp.Scope[0], Params: sp.Params}
	if _, err := e.verA.Verify(ctx, tok, r); err != nil {
		t.Fatalf("approved delete: %v", err)
	}
	_, err := e.verA.Verify(ctx, tok, r)
	mustDeny(t, err, "replay")

	// Every parameter change after approval invalidates the approval at issuance.
	changes := map[string]func(*Spec){
		"param":       func(s *Spec) { s.Params = map[string]string{"recursive": "true"} },
		"target":      func(s *Spec) { s.Scope = []string{"fs:/work/proj/important.txt"} },
		"subject":     func(s *Spec) { s.Subject = "agent:other" },
		"operation":   func(s *Spec) { s.Operation = "secret.disclose" },
		"constraints": func(s *Spec) { s.Constraints = map[string]string{"window": "24h"} },
	}
	for name, ch := range changes {
		sp := deleteSpec()
		req, err := e.sup.RequestApproval(ctx, sp)
		if err != nil {
			t.Fatal(err)
		}
		a := e.approve(t, e.approverK, "alice-phone", human, sp, req)
		ch(&sp)
		if _, _, err := e.sup.Issue(ctx, sp, a); !errors.Is(err, ErrDenied) {
			t.Errorf("%s changed after approval: issued (%v)", name, err)
		}
	}
	// And at the enforcement point: same approved capability, different execution params.
	tok2, sp2 := e.approvedDelete(t)
	_, err = e.verA.Verify(ctx, tok2, Request{Subject: agent, Operation: "fs.delete", Resource: sp2.Scope[0], Params: map[string]string{"recursive": "true"}})
	mustDeny(t, err, "parameters changed")
}

func TestApprovalSeparationOfPowers(t *testing.T) {
	e := newEnv(t)
	sp := deleteSpec()
	req, err := e.sup.RequestApproval(ctx, sp)
	if err != nil {
		t.Fatal(err)
	}
	// No approval at all.
	_, _, err = e.sup.Issue(ctx, sp, "")
	mustDeny(t, err, "approval")
	// The agent approves itself with a key registered to its own subject.
	_, _, err = e.sup.Issue(ctx, sp, e.approve(t, e.agentK, "agent-key", agent, sp, req))
	mustDeny(t, err, "differ from the requester")
	// The supervisor makes its own approver key (it has none registered).
	_, supPriv := key(t)
	_, _, err = e.sup.Issue(ctx, sp, e.approve(t, supPriv, "sup-own-key", e.sup.ID, sp, req))
	mustDeny(t, err, "approver key")
	// A registered key id, but the signature is someone else's.
	_, _, err = e.sup.Issue(ctx, sp, e.approve(t, supPriv, "alice-phone", human, sp, req))
	mustDeny(t, err, "bad signature")
	// Alice's real key, but claiming to be bob.
	_, _, err = e.sup.Issue(ctx, sp, e.approve(t, e.approverK, "alice-phone", other, sp, req))
	mustDeny(t, err, "registered approver")
	// Approval for tenant A presented for tenant B.
	spB := sp
	spB.Tenant = tenantB
	_, _, err = e.sup.Issue(ctx, spB, e.approve(t, e.approverK, "alice-phone", human, sp, req))
	mustDeny(t, err, "")
	// Expired approval.
	a := e.approve(t, e.approverK, "alice-phone", human, sp, req)
	e.now = e.now.Add(3 * time.Minute)
	_, _, err = e.sup.Issue(ctx, sp, a)
	mustDeny(t, err, "expired")
}

// A fully compromised supervisor (issuer key in hand) still cannot produce a
// sensitive capability an enforcement point accepts without a real approval.
func TestCompromisedIssuerCannotSkipApproval(t *testing.T) {
	e := newEnv(t)
	sp := deleteSpec()
	d, _ := OpDigest(sp.Tenant, sp.Subject, sp.Operation, sp.Scope, sp.Params, nil, 3)
	base := Capability{V: 1, ID: newUUID(), Tenant: tenantA, Subject: agent, Operation: "fs.delete", Scope: sp.Scope,
		OpDigest: d, PolicyVersion: 3, NotBefore: e.now.Unix(), ExpiresAt: e.now.Add(time.Minute).Unix(), MaxUses: 1, Nonce: randHex(16)}
	r := Request{Subject: agent, Operation: "fs.delete", Resource: sp.Scope[0], Params: sp.Params}

	noApproval, _ := sign(e.issuerA, capPrefix, capDomain, base)
	_, err := e.verA.Verify(ctx, noApproval, r)
	mustDeny(t, err, "without a single-use approval")

	// Reuse a genuine approval for a different (wider) operation: recursive delete.
	tok, _ := e.approvedDelete(t)
	var genuine Capability
	if _, err := open(tok, capPrefix, capDomain, e.verA.IssuerKey, &genuine); err != nil {
		t.Fatal(err)
	}
	wider := genuine
	wider.ID, wider.Nonce = newUUID(), randHex(16)
	wider.OpDigest, _ = OpDigest(tenantA, agent, "fs.delete", sp.Scope, map[string]string{"recursive": "true"}, nil, 3)
	wt, _ := sign(e.issuerA, capPrefix, capDomain, wider)
	_, err = e.verA.Verify(ctx, wt, Request{Subject: agent, Operation: "fs.delete", Resource: sp.Scope[0], Params: map[string]string{"recursive": "true"}})
	mustDeny(t, err, "different operation")

	// The supervisor's own identity as approver (a key registered to it by mistake):
	// refused by the verifier independently of Issue.
	supSp := sp
	req := ApprovalRequest{ID: newUUID(), Requester: agent}
	supApproval := e.approve(t, e.agentK, "sup-key", "supervisor:main", supSp, req)
	sc := base
	sc.ID, sc.Nonce, sc.ApprovalRef, sc.Approval = newUUID(), randHex(16), req.ID, supApproval
	sct, _ := sign(e.issuerA, capPrefix, capDomain, sc)
	_, err = e.verA.Verify(ctx, sct, r)
	mustDeny(t, err, "supervisor cannot be an approver")

	// Same approval, many uses.
	multi := genuine
	multi.ID, multi.Nonce, multi.MaxUses = newUUID(), randHex(16), 100
	mt, _ := sign(e.issuerA, capPrefix, capDomain, multi)
	_, err = e.verA.Verify(ctx, mt, r)
	mustDeny(t, err, "single-use")

	// Same approval, longer life than the approval allows.
	long := genuine
	long.ID, long.Nonce, long.ExpiresAt = newUUID(), randHex(16), e.now.Add(time.Hour).Unix()
	lt, _ := sign(e.issuerA, capPrefix, capDomain, long)
	_, err = e.verA.Verify(ctx, lt, r)
	mustDeny(t, err, "outlives")
}

func TestCanonicalisation(t *testing.T) {
	a, err := OpDigest(tenantA, agent, "fs.read", []string{"b", "a"}, map[string]string{"x": "1", "y": "2"}, nil, 1)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := OpDigest(tenantA, agent, "fs.read", []string{"a", "b"}, map[string]string{"y": "2", "x": "1"}, nil, 1)
	if a != b {
		t.Fatal("digest depends on input order")
	}
	// Distinct invalid-UTF-8 values would both encode as U+FFFD and collide.
	if _, err := OpDigest(tenantA, agent, "fs.read", []string{"a"}, map[string]string{"p": "\xff"}, nil, 1); err == nil {
		t.Fatal("invalid UTF-8 accepted")
	}
	for _, bad := range []struct{ sub, key string }{{"agent:\xff", "p"}, {agent, "p\xff"}, {"agent:\xfe", "p"}} {
		if _, err := OpDigest(tenantA, bad.sub, "fs.read", []string{"a"}, map[string]string{bad.key: "v"}, nil, 1); err == nil {
			t.Fatalf("invalid UTF-8 subject/key accepted: %q %q", bad.sub, bad.key)
		}
	}
	for _, bad := range []string{"del\u202Eexe.txt", "a\u200Bb", "x\u2066y", "tab\there", "nl\n", "bom\uFEFF"} {
		if _, err := OpDigest(tenantA, agent, "fs.read", []string{"a"}, map[string]string{"p": bad}, nil, 1); err == nil {
			t.Errorf("control/format character accepted in a param shown to approvers: %q", bad)
		}
		if _, err := OpDigest(tenantA, agent, "fs.read", []string{"fs:/" + bad}, nil, nil, 1); err == nil {
			t.Errorf("control/format character accepted in a resource: %q", bad)
		}
	}
	if _, err := OpDigest(tenantA, agent, "fs.read", []string{"fs:/שלום/é"}, map[string]string{"p": "ünïcode ok"}, nil, 1); err != nil {
		t.Errorf("ordinary non-ASCII text refused: %v", err)
	}
	if _, err := OpDigest(tenantA, agent, "fs.read", []string{"a", "a"}, nil, nil, 1); err == nil {
		t.Fatal("duplicate scope accepted")
	}
	if _, err := OpDigest(tenantA, agent, "fs.delete", []string{"fs:/work/"}, nil, nil, 1); err == nil {
		t.Fatal("prefix scope accepted for a sensitive operation")
	}
	if _, err := OpDigest("11111111-1111-4111-8111-11111111111A", agent, "fs.read", []string{"a"}, nil, nil, 1); err == nil {
		t.Fatal("non-canonical tenant accepted")
	}
	if _, _, err := newEnv(t).sup.Issue(ctx, Spec{Tenant: tenantA, Subject: agent, Operation: "fs.read", Scope: []string{"a"}, TTL: 2 * time.Hour, MaxUses: 1}, ""); err == nil {
		t.Fatal("TTL above MaxTTL accepted")
	}
}

func chain(payloads ...string) []AuditEntry {
	prev := make([]byte, 32)
	tb, _ := uuidBytes(tenantA)
	var out []AuditEntry
	for i, p := range payloads {
		var seq [8]byte
		binary.BigEndian.PutUint64(seq[:], uint64(i))
		h := sha256.Sum256(append(append(append(append([]byte{}, prev...), tb...), seq[:]...), p...))
		out = append(out, AuditEntry{tenantA, int64(i), []byte(p), prev, h[:]})
		prev = h[:]
	}
	return out
}

func TestAuditChainVerification(t *testing.T) {
	es := chain(`{"kind":"issue"}`, `{"kind":"consume"}`, `{"kind":"revoke"}`)
	head, err := VerifyChain(es, nil)
	if err != nil || head.Seq != 2 {
		t.Fatal(head, err)
	}
	mod := append([]AuditEntry{}, es...)
	mod[1].Payload = []byte(`{"kind":"deny"}`)
	if _, err := VerifyChain(mod, nil); err == nil || !strings.Contains(err.Error(), "seq 1") {
		t.Fatalf("modified entry not detected: %v", err)
	}
	if _, err := VerifyChain([]AuditEntry{es[0], es[2]}, nil); err == nil {
		t.Fatal("deleted entry not detected")
	}
	if _, err := VerifyChain(es[:2], &head); err == nil {
		t.Fatal("truncation below the anchor not detected")
	}
	rewritten := chain(`{"kind":"issue"}`, `{"kind":"consume"}`, `{"kind":"other"}`)
	if _, err := VerifyChain(rewritten, &head); err == nil {
		t.Fatal("rewritten history not detected by the anchor")
	}
	if h, err := ParseHead(head.String()); err != nil || h.Seq != head.Seq {
		t.Fatal("head round trip", err)
	}
	// A negative anchor used to index entries[-1] and panic.
	if _, err := ParseHead("-1:" + strings.Repeat("00", 32)); err == nil {
		t.Fatal("negative seq accepted")
	}
	if _, err := VerifyChain(es, &Head{Seq: -1, Hash: head.Hash}); err == nil {
		t.Fatal("negative anchor accepted")
	}
	// The same rows relabelled as another tenant's chain do not verify (tenant is hashed).
	moved := append([]AuditEntry{}, es...)
	for i := range moved {
		moved[i].Tenant = tenantB
	}
	if _, err := VerifyChain(moved, nil); err == nil {
		t.Fatal("chain moved to another tenant still verifies")
	}
}

// Re-review #3: an event VerifyApprovals cannot decode is a failure, not a skip.
func TestVerifyApprovalsFailsClosedOnUndecodable(t *testing.T) {
	if err := VerifyApprovals([]AuditEntry{{Seq: 1, Payload: []byte("{not json")}}, nil); err == nil {
		t.Fatal("undecodable audit event was skipped")
	}
}
