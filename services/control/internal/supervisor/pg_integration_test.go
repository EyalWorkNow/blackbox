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
	super                     *pgx.Conn
	dbName                    string
	owner, sup, enf, adm, aud *pgxpool.Pool
	supervisor                *Supervisor
	pubs                      map[string]ed25519.PublicKey
	alice                     ed25519.PrivateKey
	dsns                      map[string]string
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
	roles := []string{"owner", "supervisor", "enforcer", "admin", "auditor"}
	pass := map[string]string{}
	for _, r := range roles {
		pass[r] = rh(16)
		exec(t, super, fmt.Sprintf("CREATE ROLE bb_%s_%s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", r, suffix, pass[r]))
	}
	exec(t, super, fmt.Sprintf("CREATE DATABASE %s OWNER bb_owner_%s", e.dbName, suffix))
	t.Cleanup(func() {
		for _, p := range []*pgxpool.Pool{e.owner, e.sup, e.enf, e.adm, e.aud} {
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
	for r, k := range map[string]Role{"supervisor": RoleSupervisor, "enforcer": RoleEnforcer, "admin": RoleAdmin, "auditor": RoleAuditor} {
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
	e.owner, e.sup, e.enf, e.adm, e.aud = pool("owner"), pool("supervisor"), pool("enforcer"), pool("admin"), pool("auditor")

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
	return &Verifier{Tenant: tn, IssuerKey: e.pubs[tn], Approvers: en, Online: en, PolicyVersion: 3}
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
	es, err := ReadAudit(context.Background(), e.aud)
	if err != nil {
		t.Fatal(err)
	}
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
	want := "approver.register,issue,consume,deny,approval.request,approve,issue,consume,deny"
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
	es, _ := ReadAudit(ctx, e.aud)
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
	sp.TTL = time.Second
	tok, c := e.issue(t, sp)
	time.Sleep(2100 * time.Millisecond)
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
	d, _ := hex.DecodeString(req.OpDigest)
	reg := func(approver, keyID string, digest []byte, maxUses int) error {
		_, err := e.sup.Exec(ctx, `SELECT sup.register_capability($1,$2,$3,'fs.delete',$4,$5,$6,$7,now(),now()+interval '1 minute',$8,$9,$10)`,
			newUUID(), tenantA, agent, digest, make([]byte, 32), []byte(rh(8))[:16], maxUses, req.ID, approver, keyID)
		return err
	}
	flipped := append([]byte{}, d...)
	flipped[0] ^= 1
	for name, err := range map[string]error{
		"self-approval (approver = requester)": reg(carol, "carol-key", d, 1),
		"agent approves itself (= subject)":    reg(agent, "agent-key", d, 1),
		"unregistered approver":                reg("supervisor:main", "sup-key", d, 1),
		"key of another approver":              reg(other, "alice-phone", d, 1),
		"different operation digest":           reg(human, "alice-phone", flipped, 1),
		"more than one use":                    reg(human, "alice-phone", d, 5),
	} {
		if code(err) != "BB403" {
			t.Errorf("%s: want BB403, got %v", name, err)
		}
	}
	if err := reg(human, "alice-phone", d, 1); err != nil {
		t.Fatalf("matching registration: %v", err)
	}
	if code(reg(human, "alice-phone", d, 1)) != "BB403" {
		t.Error("one approval request became two capabilities")
	}

	// Direct table writes and admin/enforcer functions are not available to it.
	for name, sql := range map[string]string{
		"reset use count":       `UPDATE sup.capabilities SET uses = 0`,
		"un-revoke":             `UPDATE sup.capabilities SET revoked_at = NULL`,
		"register approver":     `SELECT sup.register_approver('` + tenantA + `','k','x', decode(repeat('00',32),'hex'))`,
		"insert approver key":   `INSERT INTO sup.approver_keys VALUES ('` + tenantA + `','k','x',decode(repeat('00',32),'hex'))`,
		"write audit":           `INSERT INTO sup.audit VALUES (999, '\x00', decode(repeat('00',32),'hex'), decode(repeat('00',32),'hex'))`,
		"rewrite audit":         `UPDATE sup.audit SET payload = '\x00'`,
		"internal audit append": `SELECT sup.audit_append('x', NULL, NULL, NULL, NULL)`,
		"consume (enforcer)":    `SELECT sup.consume(gen_random_uuid(), '` + tenantA + `', 'a', 'fs.read', '\x00', '\x00', 'r')`,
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
		"enforcer issues":      `SELECT sup.register_capability(gen_random_uuid(),'` + tenantA + `','a','fs.read','\x00','\x00','\x00',1,now(),now(),NULL,NULL,NULL)`,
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
	mustDeny(t, err, "another tenant")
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
	es, err := ReadAudit(ctx, e.aud)
	if err != nil {
		t.Fatal(err)
	}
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
	if _, err := e.owner.Exec(ctx, `UPDATE sup.audit SET payload = payload WHERE seq = 1`); code(err) != "BB409" {
		t.Fatalf("owner update: %v", err)
	}
	if _, err := e.owner.Exec(ctx, `DELETE FROM sup.audit WHERE seq = 1`); code(err) != "BB409" {
		t.Fatalf("owner delete: %v", err)
	}
	// A database superuser can; the separate verifier detects it.
	sc, err := pgx.Connect(ctx, strings.Replace(os.Getenv("BLACKBOX_TEST_PG_OWNER_DSN"), "/blackbox?", "/"+e.dbName+"?", 1))
	if err != nil {
		t.Fatal(err)
	}
	defer sc.Close(ctx)
	exec(t, sc, `ALTER TABLE sup.audit DISABLE TRIGGER USER`)
	exec(t, sc, `UPDATE sup.audit SET payload = convert_to(replace(convert_from(payload,'UTF8'), 'consume', 'deny'), 'UTF8') WHERE seq = 2`)
	es, _ = ReadAudit(ctx, e.aud)
	if _, err := VerifyChain(es, nil); err == nil || !strings.Contains(err.Error(), "seq 2") {
		t.Fatalf("edited entry not detected: %v", err)
	}
	t.Logf("edit detected: %v", must(VerifyChain(es, nil)))
	if out, err := tool(); err == nil {
		t.Fatalf("bbauditverify accepted an edited chain: %s", out)
	} else {
		t.Logf("bbauditverify: %s (%v)", out, err)
	}
	exec(t, sc, `DELETE FROM sup.audit WHERE seq >= 2`)
	es, _ = ReadAudit(ctx, e.aud)
	if _, err := VerifyChain(es, nil); err != nil {
		t.Fatalf("a clean prefix verifies without an anchor (expected): %v", err)
	}
	_, err = VerifyChain(es, &anchor)
	if err == nil {
		t.Fatal("tail truncation not detected with the exported anchor")
	}
	t.Logf("truncation detected only with anchor: %v", err)
	if out, err := tool("-anchor", anchor.String()); err == nil {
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
	exec(t, hold, `SELECT pg_advisory_lock(727290)`)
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
	exec(t, hold, `SELECT pg_advisory_unlock(727290)`)
	wg.Wait()
	if ok.Load() != 1 {
		t.Fatalf("max_uses=1 but %d parked concurrent uses succeeded", ok.Load())
	}
}
