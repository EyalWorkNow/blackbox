//go:build integration

// Real PostgreSQL (make integration). A fresh database, a non-superuser owner and
// one login role per supervisor.Role; everything is dropped afterwards.
package supervisor

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/url"
	"os"
	osexec "os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

type pgEnv struct {
	super                           *pgx.Conn
	dbName                          string
	owner, sup, enf, enfB, adm, aud *pgxpool.Pool
	supervisor                      *Supervisor
	pubs                            map[string]ed25519.PublicKey
	alice                           ed25519.PrivateKey
	dsns, roleNames                 map[string]string
}

func rh(n int) string { b := make([]byte, n); _, _ = rand.Read(b); return hex.EncodeToString(b) }

func dsnFor(t *testing.T, base, dbName, user, pass string) string {
	u, err := url.Parse(base)
	if err != nil {
		t.Fatal(err)
	}
	u.Path, u.User = "/"+dbName, url.UserPassword(user, pass)
	return u.String()
}

func pgSetup(t *testing.T) *pgEnv {
	t.Helper()
	ctx := context.Background()
	base := os.Getenv("BLACKBOX_TEST_PG_OWNER_DSN")
	if base == "" {
		t.Fatal("BLACKBOX_TEST_PG_OWNER_DSN not set (integration tests never skip silently)")
	}
	super, err := pgx.Connect(ctx, base)
	if err != nil {
		t.Fatal(err)
	}
	e := &pgEnv{super: super, dbName: "bb_sup_" + rh(6), dsns: map[string]string{}}
	suffix := rh(4)
	roles := []string{"owner", "supervisor", "enforcer", "enforcerb", "admin", "auditor"}
	pass := map[string]string{}
	for _, r := range roles {
		pass[r] = rh(16)
		exec(t, super, fmt.Sprintf("CREATE ROLE bb_%s_%s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", r, suffix, pass[r]))
	}
	exec(t, super, fmt.Sprintf("CREATE DATABASE %s OWNER bb_owner_%s", e.dbName, suffix))
	t.Cleanup(func() {
		for _, p := range []*pgxpool.Pool{e.owner, e.sup, e.enf, e.enfB, e.adm, e.aud} {
			if p != nil {
				p.Close()
			}
		}
		_, _ = super.Exec(ctx, "DROP DATABASE IF EXISTS "+e.dbName+" WITH (FORCE)")
		for _, r := range roles {
			_, _ = super.Exec(ctx, "DROP ROLE IF EXISTS bb_"+r+"_"+suffix)
		}
		super.Close(ctx)
	})
	for _, r := range roles {
		e.dsns[r] = dsnFor(t, base, e.dbName, "bb_"+r+"_"+suffix, pass[r])
	}
	oc, err := pgx.Connect(ctx, e.dsns["owner"])
	if err != nil {
		t.Fatal(err)
	}
	defer oc.Close(ctx)
	if err := db.Migrate(ctx, oc); err != nil {
		t.Fatal(err)
	}
	for r, k := range map[string]Role{"supervisor": RoleSupervisor, "enforcer": RoleEnforcer, "enforcerb": RoleEnforcer, "admin": RoleAdmin, "auditor": RoleAuditor} {
		if err := Grant(ctx, oc, k, "bb_"+r+"_"+suffix); err != nil {
			t.Fatal(err)
		}
	}
	pool := func(r string) *pgxpool.Pool {
		p, err := pgxpool.New(ctx, e.dsns[r])
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	e.owner, e.sup, e.enf, e.enfB, e.adm, e.aud = pool("owner"), pool("supervisor"), pool("enforcer"), pool("enforcerb"), pool("admin"), pool("auditor")
	e.roleNames = map[string]string{"enforcer": "bb_enforcer_" + suffix, "enforcerb": "bb_enforcerb_" + suffix}
	// Each enforcement point serves one tenant (review finding 6).
	if err := (PGAdmin{e.adm}).BindEnforcer(ctx, e.roleNames["enforcer"], tenantA); err != nil {
		t.Fatal(err)
	}
	if err := (PGAdmin{e.adm}).BindEnforcer(ctx, e.roleNames["enforcerb"], tenantB); err != nil {
		t.Fatal(err)
	}

	e.pubs = map[string]ed25519.PublicKey{}
	keys := map[string]ed25519.PrivateKey{}
	for _, tn := range []string{tenantA, tenantB} {
		pub, priv, _ := ed25519.GenerateKey(rand.Reader)
		e.pubs[tn], keys[tn] = pub, priv
	}
	alicePub, alicePriv, _ := ed25519.GenerateKey(rand.Reader)
	e.alice = alicePriv
	if err := (PGAdmin{e.adm}).RegisterApprover(ctx, tenantA, "alice-phone", human, alicePub); err != nil {
		t.Fatal(err)
	}
	e.supervisor = &Supervisor{ID: "supervisor:main", Keys: keys, Store: PGSupervisor{e.sup}, Approvers: PGApprovers{e.sup},
		PolicyVersion: 3, MaxTTL: time.Hour}
	return e
}

func exec(t *testing.T, c *pgx.Conn, sql string) {
	t.Helper()
	if _, err := c.Exec(context.Background(), sql); err != nil {
		t.Fatalf("%s: %v", sql, err)
	}
}

func code(err error) string {
	var pe *pgconn.PgError
	if errors.As(err, &pe) {
		return pe.Code
	}
	return ""
}

func (e *pgEnv) verifier(tn string) *Verifier {
	en := PGEnforcer{e.enf}
	if tn == tenantB {
		en = PGEnforcer{e.enfB}
	}
	return &Verifier{Tenant: tn, IssuerKey: e.pubs[tn], SupervisorID: "supervisor:main", Approvers: en, Online: en, PolicyVersion: 3}
}

func (e *pgEnv) issue(t *testing.T, sp Spec) (string, *Capability) {
	t.Helper()
	tok, c, err := e.supervisor.Issue(context.Background(), sp, "")
	if err != nil {
		t.Fatal(err)
	}
	return tok, c
}

func (e *pgEnv) approvedDelete(t *testing.T) (string, Spec) {
	t.Helper()
	sp := deleteSpec()
	req, err := e.supervisor.RequestApproval(context.Background(), sp)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	d, _ := OpDigest(sp.Tenant, sp.Subject, sp.Operation, sp.Scope, sp.Params, sp.Constraints, 3)
	a, _ := SignApproval(e.alice, Approval{V: 1, RequestID: req.ID, Tenant: tenantA, Requester: agent, Subject: agent, OpDigest: d,
		Approver: human, KeyID: "alice-phone", NotBefore: now.Unix(), ExpiresAt: now.Add(2 * time.Minute).Unix()})
	tok, _, err := e.supervisor.Issue(context.Background(), sp, a)
	if err != nil {
		t.Fatal(err)
	}
	return tok, sp
}

func (e *pgEnv) auditKinds(t *testing.T) []string {
	t.Helper()
	all, err := ReadAudit(context.Background(), e.aud)
	if err != nil {
		t.Fatal(err)
	}
	es := SplitByTenant(all)[tenantA]
	if _, err := VerifyChain(es, nil); err != nil {
		t.Fatalf("audit chain: %v", err)
	}
	var k []string
	for _, x := range es {
		ev, err := DecodeEvent(x.Payload)
		if err != nil {
			t.Fatal(err)
		}
		k = append(k, ev.Kind)
	}
	return k
}

// issueShortLived issues a capability whose TTL is short on purpose. Issue
// truncates the expiry to whole seconds and the database refuses an expiry
// that is already past when it registers the capability, so under host load a
// short-lived capability can die before it is registered (seen with 1 s, and
// once with 3 s, at load average ~80). That is a setup failure: it is retried
// (bounded); the expiry assertions themselves are not.
func (e *pgEnv) issueShortLived(t *testing.T, sp Spec) (string, *Capability) {
	t.Helper()
	for attempt := 1; ; attempt++ {
		tok, c, err := e.supervisor.Issue(context.Background(), sp, "")
		if err == nil {
			return tok, c
		}
		if attempt == 5 || !strings.Contains(err.Error(), "capability expiry out of range") {
			t.Fatal(err)
		}
		t.Logf("setup: short-lived capability expired before registration (attempt %d), retrying", attempt)
	}
}

// waitDBClockPast blocks until the DATABASE clock (the clock sup.consume uses)
// is at or past unix second ts, instead of sleeping a fixed wall-clock time.
func (e *pgEnv) waitDBClockPast(t *testing.T, ts int64) {
	t.Helper()
	for deadline := time.Now().Add(2 * time.Minute); ; time.Sleep(50 * time.Millisecond) {
		var past bool
		if err := e.owner.QueryRow(context.Background(), `SELECT clock_timestamp() >= to_timestamp($1)`, ts).Scan(&past); err != nil {
			t.Fatal(err)
		}
		if past {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("database clock did not reach %d", ts)
		}
	}
}

var readReq = Request{Subject: agent, Operation: "fs.read", Resource: "fs:/work/proj/a.go"}

func TestPGIssueConsumeReplayAudit(t *testing.T) {
	e := pgSetup(t)
	v := e.verifier(tenantA)
	sp := readSpec()
	sp.MaxUses = 1
	tok, _ := e.issue(t, sp)
	if _, err := v.Verify(ctx, tok, readReq); err != nil {
		t.Fatal(err)
	}
	_, err := v.Verify(ctx, tok, readReq)
	mustDeny(t, err, "already used (replay)")

	dtok, dsp := e.approvedDelete(t)
	dr := Request{Subject: agent, Operation: "fs.delete", Resource: dsp.Scope[0], Params: dsp.Params}
	if _, err := v.Verify(ctx, dtok, dr); err != nil {
		t.Fatalf("approved delete: %v", err)
	}
	_, err = v.Verify(ctx, dtok, dr)
	mustDeny(t, err, "replay")

	got := strings.Join(e.auditKinds(t), ",")
	want := "enforcer.bind,approver.register,issue,consume,deny,approval.request,approve,issue,consume,deny"
	if got != want {
		t.Fatalf("audit kinds\n got %s\nwant %s", got, want)
	}
	t.Logf("audit: %s", got)
}

func TestPGConcurrentReplayIsAtomic(t *testing.T) {
	e := pgSetup(t)
	v := e.verifier(tenantA)
	sp := readSpec()
	sp.MaxUses = 3
	tok, _ := e.issue(t, sp)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 40 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.Verify(ctx, tok, readReq); err == nil {
				ok.Add(1)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 3 {
		t.Fatalf("max_uses=3 but %d uses succeeded", ok.Load())
	}
	t.Logf("40 concurrent uses of a max_uses=3 capability: %d succeeded", ok.Load())
}

func TestPGRevocation(t *testing.T) {
	e := pgSetup(t)
	v, sup := e.verifier(tenantA), PGSupervisor{e.sup}
	many := readSpec()
	many.MaxUses = 100

	t1, c1 := e.issue(t, many)
	t2, _ := e.issue(t, many)
	if err := sup.RevokeCapability(ctx, tenantA, c1.ID); err != nil {
		t.Fatal(err)
	}
	_, err := v.Verify(ctx, t1, readReq)
	mustDeny(t, err, "capability revoked")
	if _, err := v.Verify(ctx, t2, readReq); err != nil {
		t.Fatalf("revoking one capability affected another: %v", err)
	}

	other := many
	other.Subject = "agent:other"
	t3, _ := e.issue(t, other)
	time.Sleep(10 * time.Millisecond)
	if err := sup.RevokeAll(ctx, tenantA, agent); err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(ctx, t2, readReq)
	mustDeny(t, err, "agent capabilities revoked")
	if _, err := v.Verify(ctx, t3, Request{Subject: "agent:other", Operation: "fs.read", Resource: "fs:/work/proj/a"}); err != nil {
		t.Fatalf("revoking agent affected another agent: %v", err)
	}
	t4, _ := e.issue(t, many) // revoke-all is not a kill: new issuance works
	if _, err := v.Verify(ctx, t4, readReq); err != nil {
		t.Fatalf("capability issued after revoke-all: %v", err)
	}

	bSpec := many
	bSpec.Tenant = tenantB
	tb, _ := e.issue(t, bSpec)
	time.Sleep(10 * time.Millisecond)
	if err := sup.RevokeAll(ctx, tenantA, ""); err != nil {
		t.Fatal(err)
	}
	for _, tk := range []string{t3, t4} {
		r := readReq
		if tk == t3 {
			r.Subject = "agent:other"
		}
		_, err = v.Verify(ctx, tk, r)
		mustDeny(t, err, "tenant capabilities revoked")
	}
	if _, err := e.verifier(tenantB).Verify(ctx, tb, readReq); err != nil {
		t.Fatalf("revoking tenant A affected tenant B: %v", err)
	}
}

func TestPGKillSwitch(t *testing.T) {
	e := pgSetup(t)
	v, sup, adm := e.verifier(tenantA), PGSupervisor{e.sup}, PGAdmin{e.adm}
	many := readSpec()
	many.MaxUses = 1000
	tok, _ := e.issue(t, many)

	// Concurrent consumers while the kill commits: no consume may be ordered after it.
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var okAfter, okTotal atomic.Int32
	var killed atomic.Bool
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				startedAfterKill := killed.Load()
				if _, err := v.Verify(ctx, tok, readReq); err == nil {
					okTotal.Add(1)
					if startedAfterKill {
						okAfter.Add(1)
					}
				}
			}
		}()
	}
	for deadline := time.Now().Add(30 * time.Second); okTotal.Load() < 20; time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatal("load generator made no progress; the test would be vacuous")
		}
	}
	t0 := time.Now()
	if err := sup.Kill(ctx, tenantA, agent); err != nil {
		t.Fatal(err)
	}
	killed.Store(true)
	killLatency := time.Since(t0)
	time.Sleep(200 * time.Millisecond)
	close(stop)
	wg.Wait()
	if okAfter.Load() != 0 {
		t.Fatalf("%d uses succeeded after Kill returned", okAfter.Load())
	}
	all, _ := ReadAudit(ctx, e.aud)
	es := SplitByTenant(all)[tenantA]
	killSeq, lastConsume := int64(-1), int64(-1)
	for _, x := range es {
		ev, _ := DecodeEvent(x.Payload)
		switch ev.Kind {
		case "kill":
			killSeq = x.Seq
		case "consume":
			lastConsume = x.Seq
		}
	}
	if killSeq < 0 || lastConsume < 0 || lastConsume > killSeq {
		t.Fatalf("consume at seq %d is after kill at seq %d", lastConsume, killSeq)
	}
	t.Logf("kill committed in %v under load; last consume seq %d < kill seq %d; 0 uses after kill", killLatency, lastConsume, killSeq)

	_, err := v.Verify(ctx, tok, readReq)
	mustDeny(t, err, "agent kill switch")
	if _, _, err := e.supervisor.Issue(ctx, many, ""); !errors.Is(err, ErrDenied) {
		t.Fatalf("issuance during kill: %v", err)
	}
	// The supervisor cannot lift a kill.
	if _, err := e.sup.Exec(ctx, `SELECT sup.unkill($1, $2)`, tenantA, agent); code(err) != "42501" {
		t.Fatalf("supervisor lifted a kill: %v", err)
	}
	if err := adm.Unkill(ctx, tenantA, agent); err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(ctx, tok, readReq)
	mustDeny(t, err, "agent capabilities revoked") // unkill does not revive old capabilities
	fresh, _ := e.issue(t, many)
	if _, err := v.Verify(ctx, fresh, readReq); err != nil {
		t.Fatalf("after unkill: %v", err)
	}

	// Tenant-wide kill, tenant B unaffected.
	bSpec := many
	bSpec.Tenant = tenantB
	tb, _ := e.issue(t, bSpec)
	if err := sup.Kill(ctx, tenantA, ""); err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(ctx, fresh, readReq)
	mustDeny(t, err, "tenant kill switch")
	if _, err := e.verifier(tenantB).Verify(ctx, tb, readReq); err != nil {
		t.Fatalf("tenant A kill affected tenant B: %v", err)
	}
}

func TestPGExpiryUsesDatabaseClock(t *testing.T) {
	e := pgSetup(t)
	sp := readSpec()
	sp.TTL = 5 * time.Second
	tok, c := e.issueShortLived(t, sp)
	e.waitDBClockPast(t, c.ExpiresAt)
	v := e.verifier(tenantA)
	v.Now = func() time.Time { return time.Unix(c.NotBefore, 0) } // enforcement point whose clock is stuck in the past
	_, err := v.Verify(ctx, tok, readReq)
	mustDeny(t, err, "expired")
}

func TestPGFailClosedWhenOffline(t *testing.T) {
	e := pgSetup(t)
	tok, _ := e.issue(t, readSpec())
	dead, err := pgxpool.New(ctx, "postgres://nobody:x@127.0.0.1:1/none?connect_timeout=1")
	if err != nil {
		t.Fatal(err)
	}
	defer dead.Close()
	v := e.verifier(tenantA)
	v.Online = PGEnforcer{dead}
	_, err = v.Verify(ctx, tok, readReq)
	mustDeny(t, err, "online check unavailable")
}

// The database is a second layer: a supervisor that skips its own Go checks
// (compromised process holding the supervisor role) is still refused.
func TestPGCompromisedSupervisorRole(t *testing.T) {
	e := pgSetup(t)
	const carol = "https://idp.test#carol" // the human who launched the agent and asks for the delete
	adm := PGAdmin{e.adm}
	for id, sub := range map[string]string{"carol-key": carol, "agent-key": agent} { // registry misconfigurations
		pub, _, _ := ed25519.GenerateKey(rand.Reader)
		if err := adm.RegisterApprover(ctx, tenantA, id, sub, pub); err != nil {
			t.Fatal(err)
		}
	}
	sp := deleteSpec()
	sp.Requester = carol
	req, err := e.supervisor.RequestApproval(ctx, sp)
	if err != nil {
		t.Fatal(err)
	}
	// The compromised supervisor holds the issuer key and the supervisor role and
	// hand-builds tokens. The DB derives the row from the token and re-checks the
	// approval CLAIMS (it cannot verify the signature: see TestPGForgedApprovalIsAudited).
	now := time.Now()
	approval := func(approver, keyID, digest, requestID string, exp time.Time) string {
		a, _ := SignApproval(e.alice, Approval{V: 1, RequestID: requestID, Tenant: tenantA, Requester: carol, Subject: agent,
			OpDigest: digest, Approver: approver, KeyID: keyID, NotBefore: now.Unix(), ExpiresAt: exp.Unix()})
		return a
	}
	good := approval(human, "alice-phone", req.OpDigest, req.ID, now.Add(2*time.Minute))
	capTok := func(mut func(*Capability)) string {
		c := Capability{V: 1, ID: newUUID(), Tenant: tenantA, Subject: agent, Operation: "fs.delete", Scope: sp.Scope,
			OpDigest: req.OpDigest, PolicyVersion: 3, NotBefore: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(),
			MaxUses: 1, ApprovalRef: req.ID, Approval: good, Nonce: randHex(16)}
		mut(&c)
		tok, _ := sign(e.supervisor.Keys[tenantA], capPrefix, capDomain, c)
		return tok
	}
	reg := func(tok string) error {
		_, err := e.sup.Exec(ctx, `SELECT sup.register_capability($1)`, tok)
		return err
	}
	flipped := strings.Repeat("0", 64)
	soon := now.Add(time.Minute)
	for name, err := range map[string]error{
		"self-approval (approver = requester)": reg(capTok(func(c *Capability) { c.Approval = approval(carol, "carol-key", req.OpDigest, req.ID, soon) })),
		"agent approves itself (= subject)":    reg(capTok(func(c *Capability) { c.Approval = approval(agent, "agent-key", req.OpDigest, req.ID, soon) })),
		"unregistered approver":                reg(capTok(func(c *Capability) { c.Approval = approval("supervisor:main", "sup-key", req.OpDigest, req.ID, soon) })),
		"key of another approver":              reg(capTok(func(c *Capability) { c.Approval = approval(other, "alice-phone", req.OpDigest, req.ID, soon) })),
		"capability digest != request digest":  reg(capTok(func(c *Capability) { c.OpDigest = flipped })),
		"approval digest != capability digest": reg(capTok(func(c *Capability) { c.Approval = approval(human, "alice-phone", flipped, req.ID, soon) })),
		"approval for another request":         reg(capTok(func(c *Capability) { c.Approval = approval(human, "alice-phone", req.OpDigest, newUUID(), soon) })),
		"more than one use":                    reg(capTok(func(c *Capability) { c.MaxUses = 5 })),
		"outlives its approval":                reg(capTok(func(c *Capability) { c.ExpiresAt = now.Add(10 * time.Minute).Unix() })),
		"HIGH-1: sensitive, approval_ref NULL": reg(capTok(func(c *Capability) { c.ApprovalRef = "" })),
		"sensitive with no approval at all":    reg(capTok(func(c *Capability) { c.ApprovalRef, c.Approval = "", "" })),
		"unknown operation":                    reg(capTok(func(c *Capability) { c.Operation = "fs.nuke" })),
		"non-sensitive op carrying approval":   reg(capTok(func(c *Capability) { c.Operation = "fs.read" })),
		"garbage token":                        reg("bbcap1.!!!.x"),
	} {
		if code(err) != "BB403" {
			t.Errorf("%s: want BB403, got %v", name, err)
		}
	}
	first := capTok(func(*Capability) {})
	if err := reg(first); err != nil {
		t.Fatalf("matching registration: %v", err)
	}
	// HIGH-1: re-sign the same approval under a fresh id and nonce, repeatedly.
	for i := range 3 {
		if code(reg(capTok(func(*Capability) {}))) != "BB403" {
			t.Fatalf("replay %d: one approval request became two capabilities", i)
		}
	}
	// The registered one works exactly once at the enforcement point.
	v := e.verifier(tenantA)
	dr := Request{Subject: agent, Operation: "fs.delete", Resource: sp.Scope[0], Params: sp.Params}
	if _, err := v.Verify(ctx, first, dr); err != nil {
		t.Fatalf("registered approved capability: %v", err)
	}
	_, err = v.Verify(ctx, first, dr)
	mustDeny(t, err, "replay")

	// Direct table writes and admin/enforcer functions are not available to it.
	for name, sql := range map[string]string{
		"reset use count":       `UPDATE sup.capabilities SET uses = 0`,
		"un-revoke":             `UPDATE sup.capabilities SET revoked_at = NULL`,
		"register approver":     `SELECT sup.register_approver('` + tenantA + `','k','x', decode(repeat('00',32),'hex'))`,
		"insert approver key":   `INSERT INTO sup.approver_keys VALUES ('` + tenantA + `','k','x',decode(repeat('00',32),'hex'))`,
		"write audit":           `INSERT INTO sup.audit VALUES ('` + tenantA + `', 999, '\x00', decode(repeat('00',32),'hex'), decode(repeat('00',32),'hex'))`,
		"rewrite audit":         `UPDATE sup.audit SET payload = '\x00'`,
		"internal audit append": `SELECT sup.audit_append('x', '` + tenantA + `', NULL, NULL, NULL)`,
		"consume (enforcer)":    `SELECT sup.consume(gen_random_uuid(), '` + tenantA + `', 'a', 'fs.read', NULL, '\x00', 'r')`,
		"bind an enforcer":      `SELECT sup.bind_enforcer(current_user, '` + tenantA + `')`,
		"read documents":        `SELECT count(*) FROM bb.assets`,
		"read object keys":      `SELECT count(*) FROM bb.asset_versions`,
		"read scope key":        `SELECT key FROM bb.scope_key`,
		"read ledger key":       `SELECT key FROM bb.ledger_key`,
		"unkill (admin)":        `SELECT sup.unkill('` + tenantA + `', NULL)`,
	} {
		if _, err := e.sup.Exec(ctx, sql); code(err) != "42501" {
			t.Errorf("supervisor role: %s: want 42501, got %v", name, err)
		}
	}
	for name, sql := range map[string]string{
		"enforcer kills":       `SELECT sup.kill('` + tenantA + `', NULL)`,
		"enforcer issues":      `SELECT sup.register_capability('x')`,
		"enforcer reads keys":  `SELECT count(*) FROM sup.approver_keys`,
		"enforcer binds self":  `SELECT sup.bind_enforcer(current_user, '` + tenantB + `')`,
		"enforcer resets uses": `UPDATE sup.capabilities SET uses = 0`,
		"auditor issues":       `SELECT sup.kill('` + tenantA + `', NULL)`,
	} {
		p := e.enf
		if strings.HasPrefix(name, "auditor") {
			p = e.aud
		}
		if _, err := p.Exec(ctx, sql); code(err) != "42501" {
			t.Errorf("%s: want 42501, got %v", name, err)
		}
	}
	// Grant refuses a superuser role.
	oc, _ := pgx.Connect(ctx, e.dsns["owner"])
	defer oc.Close(ctx)
	var su string
	_ = e.super.QueryRow(ctx, `SELECT current_user`).Scan(&su)
	if err := Grant(ctx, oc, RoleSupervisor, su); err == nil {
		t.Error("Grant accepted a superuser role")
	}
}

func TestPGTokenSubstitutionAndCrossTenant(t *testing.T) {
	e := pgSetup(t)
	tok, c := e.issue(t, readSpec())
	// Same id, re-signed with the issuer key for more uses and a longer life
	// (fields outside the operation digest): the registered token hash differs.
	alt := *c
	alt.MaxUses, alt.ExpiresAt = 1000, c.ExpiresAt+3000
	altTok, _ := sign(e.supervisor.Keys[tenantA], capPrefix, capDomain, alt)
	_, err := e.verifier(tenantA).Verify(ctx, altTok, readReq)
	mustDeny(t, err, "token differs")
	// Online check with the tenant swapped.
	cb := *c
	cb.Tenant = tenantB
	err = PGEnforcer{e.enf}.Consume(ctx, &cb, tokenDigest(tok), "fs:/work/proj/a")
	mustDeny(t, err, "not bound to this tenant") // tenant A's enforcer cannot act for B
	err = PGEnforcer{e.enfB}.Consume(ctx, &cb, tokenDigest(tok), "fs:/work/proj/a")
	mustDeny(t, err, "another tenant") // tenant B's enforcer presented a tenant-A capability
	// Unregistered capability id.
	ghost := *c
	ghost.ID = newUUID()
	err = PGEnforcer{e.enf}.Consume(ctx, &ghost, tokenDigest(tok), "fs:/work/proj/a")
	mustDeny(t, err, "unknown capability")
}

func TestPGTamperedAuditDetected(t *testing.T) {
	e := pgSetup(t)
	v := e.verifier(tenantA)
	tok, _ := e.issue(t, readSpec())
	for range 3 {
		if _, err := v.Verify(ctx, tok, readReq); err != nil {
			t.Fatal(err)
		}
	}
	readA := func() []AuditEntry {
		all, err := ReadAudit(ctx, e.aud)
		if err != nil {
			t.Fatal(err)
		}
		return SplitByTenant(all)[tenantA]
	}
	es := readA()
	anchor, err := VerifyChain(es, nil)
	if err != nil {
		t.Fatal(err)
	}
	// The separate tool, run as the auditor role (SELECT on sup.audit only).
	bin := filepath.Join(t.TempDir(), "bbauditverify")
	if out, err := osexec.Command("go", "build", "-o", bin, "../../cmd/bbauditverify").CombinedOutput(); err != nil {
		t.Fatalf("build: %v %s", err, out)
	}
	tool := func(args ...string) (string, error) {
		c := osexec.Command(bin, args...)
		c.Env = append(os.Environ(), "BLACKBOX_AUDIT_DSN="+e.dsns["auditor"])
		out, err := c.CombinedOutput()
		return strings.TrimSpace(string(out)), err
	}
	if out, err := tool(); err != nil || !strings.HasPrefix(out, "OK ") {
		t.Fatalf("bbauditverify on a clean chain: %v %s", err, out)
	}
	// The owner cannot edit or delete (trigger), even though it owns the table.
	if _, err := e.owner.Exec(ctx, `UPDATE sup.audit SET payload = payload WHERE tenant_id = '`+tenantA+`' AND seq = 1`); code(err) != "BB409" {
		t.Fatalf("owner update: %v", err)
	}
	if _, err := e.owner.Exec(ctx, `DELETE FROM sup.audit WHERE tenant_id = '`+tenantA+`' AND seq = 1`); code(err) != "BB409" {
		t.Fatalf("owner delete: %v", err)
	}
	// A database superuser can; the separate verifier detects it.
	sc, err := pgx.Connect(ctx, strings.Replace(os.Getenv("BLACKBOX_TEST_PG_OWNER_DSN"), "/blackbox?", "/"+e.dbName+"?", 1))
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close(ctx)
	exec(t, sc, `ALTER TABLE sup.audit DISABLE TRIGGER USER`)
	exec(t, sc, `UPDATE sup.audit SET payload = convert_to(replace(convert_from(payload,'UTF8'), 'consume', 'deny'), 'UTF8') WHERE tenant_id = '`+tenantA+`' AND seq = 3`)
	es = readA()
	if _, err := VerifyChain(es, nil); err == nil || !strings.Contains(err.Error(), "seq 3") {
		t.Fatalf("edited entry not detected: %v", err)
	}
	t.Logf("edit detected: %v", must(VerifyChain(es, nil)))
	if out, err := tool(); err == nil {
		t.Fatalf("bbauditverify accepted an edited chain: %s", out)
	} else {
		t.Logf("bbauditverify: %s (%v)", out, err)
	}
	exec(t, sc, `DELETE FROM sup.audit WHERE tenant_id = '`+tenantA+`' AND seq >= 3`)
	es = readA()
	if _, err := VerifyChain(es, nil); err != nil {
		t.Fatalf("a clean prefix verifies without an anchor (expected): %v", err)
	}
	_, err = VerifyChain(es, &anchor)
	if err == nil {
		t.Fatal("tail truncation not detected with the exported anchor")
	}
	t.Logf("truncation detected only with anchor: %v", err)
	if out, err := tool("-tenant", tenantA, "-anchor", anchor.String()); err == nil {
		t.Fatalf("bbauditverify accepted a truncated chain: %s", out)
	} else {
		t.Logf("bbauditverify -anchor: %s (%v)", out, err)
	}
}

func must(_ Head, err error) error { return err }

// Deterministic replay race: hold the audit lock so every concurrent consume
// is parked after its checks; then release. Exactly one use may succeed.
func TestPGReplayRaceDeterministic(t *testing.T) {
	e := pgSetup(t)
	v := e.verifier(tenantA)
	sp := readSpec()
	sp.MaxUses = 1
	tok, _ := e.issue(t, sp)
	hold, err := pgx.Connect(ctx, e.dsns["owner"])
	if err != nil {
		t.Fatal(err)
	}
	defer hold.Close(ctx)
	exec(t, hold, `SELECT pg_advisory_lock(727290, hashtext('`+tenantA+`'))`)
	var ok atomic.Int32
	var wg sync.WaitGroup
	for range 10 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := v.Verify(ctx, tok, readReq); err == nil {
				ok.Add(1)
			}
		}()
	}
	time.Sleep(time.Second) // all consumers are now blocked inside sup.consume
	exec(t, hold, `SELECT pg_advisory_unlock(727290, hashtext('`+tenantA+`'))`)
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("max_uses=1 but %d parked concurrent uses succeeded", ok.Load())
	}
}

// The database's operation list must equal the Go list (review finding 1).
func TestPGSensitivityListMatchesGo(t *testing.T) {
	e := pgSetup(t)
	ops := []string{"fs.nuke", "FS.READ", ""}
	for op := range operations {
		ops = append(ops, string(op))
	}
	for _, op := range ops {
		var got *bool
		if err := e.owner.QueryRow(ctx, `SELECT sup.operation_sensitive($1)`, op).Scan(&got); err != nil {
			t.Fatal(err)
		}
		o := Operation(op)
		switch {
		case !o.Valid() && got != nil:
			t.Errorf("%q unknown in Go but known in SQL", op)
		case o.Valid() && (got == nil || *got != o.Sensitive()):
			t.Errorf("%q: Go sensitive=%v, SQL=%v", op, o.Sensitive(), got)
		}
	}
}

// Every stored field comes from the signed token (review finding 2).
func TestPGRowDerivedFromToken(t *testing.T) {
	e := pgSetup(t)
	sp := readSpec()
	sp.MaxUses = 2
	_, c := e.issue(t, sp)
	dtok, _ := e.approvedDelete(t)
	var dc Capability
	if _, err := open(dtok, capPrefix, capDomain, e.pubs[tenantA], &dc); err != nil {
		t.Fatal(err)
	}
	for _, want := range []*Capability{c, &dc} {
		var op, sub, digest string
		var maxUses int
		var nbf, exp int64
		var req *string
		err := e.owner.QueryRow(ctx, `SELECT operation, subject, encode(op_digest,'hex'), max_uses,
			extract(epoch FROM not_before)::bigint, extract(epoch FROM expires_at)::bigint, request_id::text
			FROM sup.capabilities WHERE id = $1`, want.ID).Scan(&op, &sub, &digest, &maxUses, &nbf, &exp, &req)
		if err != nil {
			t.Fatal(err)
		}
		gotReq := ""
		if req != nil {
			gotReq = *req
		}
		if op != string(want.Operation) || sub != want.Subject || digest != want.OpDigest || maxUses != want.MaxUses ||
			nbf != want.NotBefore || exp != want.ExpiresAt || gotReq != want.ApprovalRef {
			t.Fatalf("row differs from token: %s %s %d %d %d %q vs %+v", op, sub, maxUses, nbf, exp, gotReq, want)
		}
	}
	// A consume claiming a different approval reference is refused.
	bad := dc
	bad.ApprovalRef = newUUID()
	err := PGEnforcer{e.enf}.Consume(ctx, &bad, tokenDigest(dtok), dc.Scope[0])
	mustDeny(t, err, "approval reference mismatch")
}

// The DB cannot check Ed25519, so a compromised supervisor CAN register a
// capability with a forged approval and get an 'approve' event written. Every
// enforcement point refuses the capability and bbauditverify flags the event.
func TestPGForgedApprovalIsAudited(t *testing.T) {
	e := pgSetup(t)
	sp := deleteSpec()
	req, err := e.supervisor.RequestApproval(ctx, sp)
	if err != nil {
		t.Fatal(err)
	}
	_, mallory, _ := ed25519.GenerateKey(rand.Reader)
	now := time.Now()
	forged, _ := SignApproval(mallory, Approval{V: 1, RequestID: req.ID, Tenant: tenantA, Requester: agent, Subject: agent,
		OpDigest: req.OpDigest, Approver: human, KeyID: "alice-phone", NotBefore: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix()})
	c := Capability{V: 1, ID: newUUID(), Tenant: tenantA, Subject: agent, Operation: "fs.delete", Scope: sp.Scope,
		OpDigest: req.OpDigest, PolicyVersion: 3, NotBefore: now.Unix(), ExpiresAt: now.Add(time.Minute).Unix(),
		MaxUses: 1, ApprovalRef: req.ID, Approval: forged, Nonce: randHex(16)}
	tok, _ := sign(e.supervisor.Keys[tenantA], capPrefix, capDomain, c)
	if _, err := e.sup.Exec(ctx, `SELECT sup.register_capability($1)`, tok); err != nil {
		t.Fatalf("expected the DB to accept (documented limitation): %v", err)
	}
	_, err = e.verifier(tenantA).Verify(ctx, tok, Request{Subject: agent, Operation: "fs.delete", Resource: sp.Scope[0], Params: sp.Params})
	mustDeny(t, err, "bad signature")
	all, _ := ReadAudit(ctx, e.aud)
	keys, err := ReadApproverKeys(ctx, e.aud)
	if err != nil {
		t.Fatal(err)
	}
	err = VerifyApprovals(SplitByTenant(all)[tenantA], keys)
	if err == nil || !strings.Contains(err.Error(), "approval signature invalid") {
		t.Fatalf("forged approval not flagged: %v", err)
	}
	t.Logf("forged approve event: %v", err)
	// A genuine approval passes the same check.
	e2 := pgSetup(t)
	e2.approvedDelete(t)
	all2, _ := ReadAudit(ctx, e2.aud)
	keys2, _ := ReadApproverKeys(ctx, e2.aud)
	if err := VerifyApprovals(SplitByTenant(all2)[tenantA], keys2); err != nil {
		t.Fatalf("genuine approval flagged: %v", err)
	}
}

// Review finding 5: times are taken after the scope lock, not at transaction start.
func TestPGRevokeAllOrderedByLockNotTxStart(t *testing.T) {
	e := pgSetup(t)
	v := e.verifier(tenantA)
	many := readSpec()
	many.MaxUses = 10
	// The revoke's transaction starts first …
	tx, err := e.sup.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer tx.Rollback(ctx)
	exec := func(sql string) {
		if _, err := tx.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	exec(`SELECT 1`) // transaction timestamp fixed here
	time.Sleep(50 * time.Millisecond)
	// … a capability is registered and committed …
	tok, _ := e.issue(t, many)
	time.Sleep(50 * time.Millisecond)
	// … then the revoke runs and commits. The capability existed before it: it must be dead.
	if _, err := tx.Exec(ctx, `SELECT sup.revoke_all($1, $2)`, tenantA, agent); err != nil {
		t.Fatal(err)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	_, err = v.Verify(ctx, tok, readReq)
	mustDeny(t, err, "agent capabilities revoked")

	// Consume inside a transaction that started before expiry is still refused after it.
	sp := readSpec()
	sp.TTL = 5 * time.Second
	var (
		tok2 string
		c2   *Capability
		etx  pgx.Tx
	)
	for attempt := 1; ; attempt++ { // setup: the transaction must start while the capability is live
		tok2, c2 = e.issueShortLived(t, sp)
		if etx, err = e.enf.Begin(ctx); err != nil {
			t.Fatal(err)
		}
		var live bool
		if err := etx.QueryRow(ctx, `SELECT now() < to_timestamp($1)`, c2.ExpiresAt).Scan(&live); err != nil {
			t.Fatal(err)
		}
		if live {
			break
		}
		_ = etx.Rollback(ctx)
		if attempt == 5 {
			t.Fatal("setup: could not start a transaction before the capability expired")
		}
	}
	defer etx.Rollback(ctx)
	e.waitDBClockPast(t, c2.ExpiresAt)
	var res string
	if err := etx.QueryRow(ctx, `SELECT sup.consume($1,$2,$3,$4,NULL,$5,$6)`, c2.ID, tenantA, agent, "fs.read", tokenDigest(tok2), "fs:/work/proj/a").Scan(&res); err != nil {
		t.Fatal(err)
	}
	if res != "expired" {
		t.Fatalf("consume in an old transaction after expiry: %q", res)
	}
}

// Review finding 6: an enforcer role acts only for the tenant it is bound to.
func TestPGEnforcerBoundToTenant(t *testing.T) {
	e := pgSetup(t)
	bSpec := readSpec()
	bSpec.Tenant = tenantB
	tokB, cB := e.issue(t, bSpec)
	enfA := PGEnforcer{e.enf}
	err := enfA.Consume(ctx, cB, tokenDigest(tokB), "fs:/work/proj/a")
	mustDeny(t, err, "not bound to this tenant")
	if _, err := e.enf.Exec(ctx, `SELECT sup.log_deny($1, NULL, 'x', 'forged deny')`, tenantB); code(err) != "BB403" {
		t.Fatalf("tenant-A enforcer wrote into tenant B's audit: %v", err)
	}
	if _, _, err := enfA.ApproverKey(ctx, tenantA, "alice-phone"); err != nil {
		t.Fatalf("own tenant's approver key: %v", err)
	}
	if _, _, err := enfA.ApproverKey(ctx, tenantB, "alice-phone"); err == nil {
		t.Fatal("tenant-A enforcer read tenant B's approver registry")
	}
	if _, err := e.verifier(tenantB).Verify(ctx, tokB, readReq); err != nil {
		t.Fatalf("tenant B's own enforcer: %v", err)
	}
	// Review finding 4: unauthenticated junk is not written to any chain.
	before, _ := ReadAudit(ctx, e.aud)
	for range 50 {
		_, _ = e.verifier(tenantA).Verify(ctx, "bbcap1."+rh(40)+"."+rh(40), readReq)
	}
	after, _ := ReadAudit(ctx, e.aud)
	if len(after) != len(before) {
		t.Fatalf("junk tokens added %d audit entries", len(after)-len(before))
	}
}

// Re-review #10: PUBLIC EXECUTE cannot be revoked per schema by default
// privileges, so every function in sup must be revoked from PUBLIC explicitly.
// A later migration that forgets it fails here.
func TestPGNoPublicExecuteInSup(t *testing.T) {
	e := pgSetup(t)
	rows, err := e.owner.Query(context.Background(), `
		SELECT p.oid::regprocedure::text FROM pg_catalog.pg_proc p
		  JOIN pg_catalog.pg_namespace n ON n.oid = p.pronamespace
		 WHERE n.nspname = 'sup' AND p.proname <> 'operation_sensitive'
		   AND (p.proacl IS NULL OR EXISTS (SELECT 1 FROM pg_catalog.aclexplode(p.proacl) a
		                                     WHERE a.grantee = 0 AND a.privilege_type = 'EXECUTE'))`)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	var open []string
	for rows.Next() {
		var f string
		if err := rows.Scan(&f); err != nil {
			t.Fatal(err)
		}
		open = append(open, f)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if len(open) > 0 {
		t.Fatalf("sup functions executable by PUBLIC: %v", open)
	}
}
