package supervisor

import (
	"testing"
	"time"
)

func TestSandboxAuthorizer(t *testing.T) {
	e := newEnv(t)
	a := SandboxAuthorizer{V: e.verA, Subject: agent, Routes: map[string]Operation{"secrets": "net.connect", "partner": "share.external"}}
	tok, _, err := e.sup.Issue(ctx, Spec{Tenant: tenantA, Subject: agent, Operation: "net.connect", Scope: []string{"secrets/"},
		Params: map[string]string{"method": "POST"}, TTL: time.Minute, MaxUses: 2}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Verify(tok, "POST", "secrets/v1/do"); err != nil {
		t.Fatalf("granted request refused: %v", err)
	}
	mustDeny(t, a.Verify(tok, "GET", "secrets/v1/do"), "parameters changed")
	mustDeny(t, a.Verify(tok, "POST", "partner/upload"), "operation mismatch")
	mustDeny(t, a.Verify(tok, "POST", "other/x"), "not mapped")
	mustDeny(t, SandboxAuthorizer{V: e.verA, Subject: "agent:other", Routes: a.Routes}.Verify(tok, "POST", "secrets/v1/do"), "another subject")
	mustDeny(t, a.Verify("", "POST", "secrets/v1/do"), "malformed")
	if err := a.Verify(tok, "POST", "secrets/v1/do"); err != nil {
		t.Fatalf("second use refused: %v", err)
	}
	mustDeny(t, a.Verify(tok, "POST", "secrets/v1/do"), "replay")

	// A sensitive route needs the human approval bound to this exact request.
	sp := Spec{Tenant: tenantA, Subject: agent, Operation: "share.external", Scope: []string{"partner/upload"},
		Params: map[string]string{"method": "POST"}, TTL: time.Minute, MaxUses: 1}
	if _, _, err := e.sup.Issue(ctx, sp, ""); err == nil {
		t.Fatal("sensitive capability issued without an approval")
	}
	req, err := e.sup.RequestApproval(ctx, sp)
	if err != nil {
		t.Fatal(err)
	}
	share, _, err := e.sup.Issue(ctx, sp, e.approve(t, e.approverK, "alice-phone", human, sp, req))
	if err != nil {
		t.Fatal(err)
	}
	mustDeny(t, a.Verify(share, "POST", "partner/other"), "outside scope")
	if err := a.Verify(share, "POST", "partner/upload"); err != nil {
		t.Fatalf("approved request refused: %v", err)
	}
	mustDeny(t, a.Verify(share, "POST", "partner/upload"), "replay")
}

func TestSecretsAuthorizer(t *testing.T) {
	e := newEnv(t)
	a := SecretsAuthorizer{V: e.verA, Ops: map[string]Operation{"http.call": "secret.use"}}
	res := tenantA + "/" + agent + "/upstream/#e3b0"
	tok, _, err := e.sup.Issue(ctx, Spec{Tenant: tenantA, Subject: agent, Operation: "secret.use", Scope: []string{tenantA + "/" + agent + "/upstream/"},
		Params: map[string]string{"op": "http.call"}, TTL: time.Minute, MaxUses: 5}, "")
	if err != nil {
		t.Fatal(err)
	}
	if err := a.Verify([]byte(tok), "http.call", res); err != nil {
		t.Fatalf("granted operation refused: %v", err)
	}
	mustDeny(t, a.Verify([]byte(tok), "db.query", res), "not mapped")
	mustDeny(t, a.Verify([]byte(tok), "http.call", tenantA+"/agent:other/upstream/#e3b0"), "another subject")
	mustDeny(t, a.Verify([]byte(tok), "http.call", tenantB+"/"+agent+"/upstream/#e3b0"), "another tenant")
	mustDeny(t, a.Verify([]byte(tok), "http.call", tenantA+"/"+agent+"/other/#e3b0"), "outside scope")
	mustDeny(t, a.Verify([]byte(tok), "http.call", "garbage"), "another tenant")
	mustDeny(t, SecretsAuthorizer{V: e.verA, Ops: map[string]Operation{"http.call": "secret.disclose"}}.Verify([]byte(tok), "http.call", res), "operation mismatch")
}
