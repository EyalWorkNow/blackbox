//go:build vault

// Integration test against a real OpenBao dev server (make vault-it).
// Env: BLACKBOX_TEST_BAO_ADDR, BLACKBOX_TEST_BAO_ROOT_TOKEN (generated at
// runtime by the make target; never committed).
package vaultproto

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"
)

type env struct {
	t    *testing.T
	addr string
	root string
	hc   *http.Client
}

func (e *env) call(method, ns, tok, path string, in any, out any) int {
	e.t.Helper()
	code, err := Call(context.Background(), e.hc, e.addr, method, ns, tok, path, in, out)
	if err != nil {
		e.t.Fatalf("%s %s (ns=%s): %v", method, path, ns, err)
	}
	return code
}

func (e *env) ok(method, ns, tok, path string, in any, out any) {
	e.t.Helper()
	if code := e.call(method, ns, tok, path, in, out); code >= 300 {
		e.t.Fatalf("%s %s (ns=%s): HTTP %d", method, path, ns, code)
	}
}

func randHex(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

type creds struct{ roleID, secretID, secretIDAccessor string }

// setupTenant creates an isolated namespace with transit, kv and approle, a
// planted canary raw secret, and one sign-only agent role per name.
func (e *env) setupTenant(ns string, agents ...string) (canary string, cs map[string]creds) {
	e.ok("POST", "", e.root, "sys/namespaces/"+ns, map[string]any{}, nil)
	e.ok("POST", ns, e.root, "sys/mounts/transit", map[string]any{"type": "transit"}, nil)
	e.ok("POST", ns, e.root, "sys/mounts/kv", map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}, nil)
	e.ok("POST", ns, e.root, "sys/auth/approle", map[string]any{"type": "approle"}, nil)
	for _, k := range []string{"agent-sign", "other-key"} {
		e.ok("POST", ns, e.root, "transit/keys/"+k, map[string]any{"type": "ed25519"}, nil)
	}
	canary = "bbcanary-" + randHex(16)
	e.ok("POST", ns, e.root, "kv/data/api-key", map[string]any{"data": map[string]string{"value": canary}}, nil)
	e.ok("POST", ns, e.root, "sys/policies/acl/agent-sign-only", map[string]any{
		"policy": `path "transit/sign/agent-sign" { capabilities = ["update"] }`}, nil)
	cs = map[string]creds{}
	for _, a := range agents {
		e.ok("POST", ns, e.root, "auth/approle/role/"+a, map[string]any{
			"token_policies": []string{"agent-sign-only"}, "token_no_default_policy": true,
			"token_ttl": "60s", "token_max_ttl": "120s", "token_type": "service",
			"secret_id_ttl": "10m",
		}, nil)
		var rid struct {
			Data struct {
				RoleID string `json:"role_id"`
			}
		}
		e.ok("GET", ns, e.root, "auth/approle/role/"+a+"/role-id", nil, &rid)
		var sid struct {
			Data struct {
				SecretID string `json:"secret_id"`
				Accessor string `json:"secret_id_accessor"`
			}
		}
		e.ok("POST", ns, e.root, "auth/approle/role/"+a+"/secret-id", map[string]any{}, &sid)
		cs[a] = creds{rid.Data.RoleID, sid.Data.SecretID, sid.Data.Accessor}
	}
	return canary, cs
}

type loginOut struct {
	Auth struct {
		ClientToken   string   `json:"client_token"`
		Accessor      string   `json:"accessor"`
		LeaseDuration int      `json:"lease_duration"`
		Policies      []string `json:"policies"`
	} `json:"auth"`
}

func (e *env) login(ns string, c creds) (loginOut, int) {
	var out loginOut
	code := e.call("POST", ns, "", "auth/approle/login", map[string]string{"role_id": c.roleID, "secret_id": c.secretID}, &out)
	return out, code
}

func TestOpenBaoBrokeredSecrets(t *testing.T) {
	e := &env{t: t, addr: os.Getenv("BLACKBOX_TEST_BAO_ADDR"), root: os.Getenv("BLACKBOX_TEST_BAO_ROOT_TOKEN"), hc: &http.Client{Timeout: 10 * time.Second}}
	if e.addr == "" || e.root == "" {
		t.Fatal("BLACKBOX_TEST_BAO_ADDR / BLACKBOX_TEST_BAO_ROOT_TOKEN not set; run `make vault-it`")
	}
	var health struct {
		Version string `json:"version"`
		Sealed  bool   `json:"sealed"`
	}
	e.ok("GET", "", "", "sys/health", nil, &health)
	t.Logf("OpenBao version %s sealed=%v", health.Version, health.Sealed)
	if health.Version != "2.7.3" {
		t.Fatalf("expected pinned OpenBao 2.7.3, got %s", health.Version)
	}

	suffix := randHex(3) // unique namespaces per run
	nsA, nsB := "tenant-a-"+suffix, "tenant-b-"+suffix
	canaryA, credsA := e.setupTenant(nsA, "agent-1", "agent-2")
	canaryB, credsB := e.setupTenant(nsB, "agent-9")

	// Approval service key (would live in the Supervisor/Approval broker).
	apub, apriv, _ := ed25519.GenerateKey(rand.Reader)
	var logs bytes.Buffer
	br := NewBroker(e.addr, apub, &logs)
	br.AddRedaction(canaryA)
	br.AddRedaction(canaryB)
	br.AddRedaction(e.root)
	br.Register("agent-1", AgentBinding{Tenant: "t-a", Namespace: nsA, RoleID: credsA["agent-1"].roleID, SecretID: credsA["agent-1"].secretID, Targets: map[string]bool{"agent-sign": true}})
	br.Register("agent-2", AgentBinding{Tenant: "t-a", Namespace: nsA, RoleID: credsA["agent-2"].roleID, SecretID: credsA["agent-2"].secretID, Targets: map[string]bool{"agent-sign": true}})
	// Misconfigured on purpose: the registry claims agent-9 may use other-key,
	// but its OpenBao policy only allows agent-sign. OpenBao must still refuse.
	br.Register("agent-9", AgentBinding{Tenant: "t-b", Namespace: nsB, RoleID: credsB["agent-9"].roleID, SecretID: credsB["agent-9"].secretID, Targets: map[string]bool{"agent-sign": true, "other-key": true}})
	br.SetPolicyVersion("t-a", 3)
	br.SetPolicyVersion("t-b", 1)

	srv1 := httptest.NewServer(br.Handler("agent-1"))
	defer srv1.Close()
	srv2 := httptest.NewServer(br.Handler("agent-2"))
	defer srv2.Close()
	srv9 := httptest.NewServer(br.Handler("agent-9"))
	defer srv9.Close()

	var responses bytes.Buffer
	capFor := func(agent, tenant, target string, input []byte, pv int64) SignedCapability {
		return Sign(apriv, Capability{Version: 1, Tenant: tenant, Agent: agent, Session: "sess-" + randHex(4), Task: "task-" + randHex(4),
			Action: "transit.sign", Target: target, ParamsSHA256: ParamsHash("transit.sign", target, input), PolicyVersion: pv,
			Nonce: randHex(16), NotAfter: time.Now().Add(2 * time.Minute).Unix(), MaxUses: 1})
	}
	post := func(srv *httptest.Server, sc SignedCapability, input []byte) (int, Response) {
		bs, _ := json.Marshal(Request{Cap: sc, Input: input})
		resp, err := http.Post(srv.URL, "application/json", bytes.NewReader(bs))
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var r Response
		raw := new(bytes.Buffer)
		_, _ = raw.ReadFrom(resp.Body)
		responses.Write(raw.Bytes())
		_ = json.Unmarshal(raw.Bytes(), &r)
		return resp.StatusCode, r
	}

	payload := []byte("commit 1a2b3c: release notes v0.1")
	firstCap := capFor("agent-1", "t-a", "agent-sign", payload, 3)

	t.Run("brokered_sign_works_and_verifies_offline", func(t *testing.T) {
		code, r := post(srv1, firstCap, payload)
		if code != 200 || !strings.HasPrefix(r.Signature, "vault:v1:") {
			t.Fatalf("brokered sign: %d %+v", code, r)
		}
		var key struct {
			Data struct {
				Keys map[string]struct {
					PublicKey string `json:"public_key"`
				} `json:"keys"`
			} `json:"data"`
		}
		e.ok("GET", nsA, e.root, "transit/keys/agent-sign", nil, &key)
		pk, _ := base64.StdEncoding.DecodeString(key.Data.Keys["1"].PublicKey)
		sig, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(r.Signature, "vault:v1:"))
		if !ed25519.Verify(pk, payload, sig) {
			t.Fatal("signature does not verify with the transit public key")
		}
	})

	t.Run("replay_of_single_use_capability_fails", func(t *testing.T) {
		if code, r := post(srv1, firstCap, payload); code != 403 || r.Error != ErrReplay.Error() {
			t.Fatalf("replay: %d %+v", code, r)
		}
	})

	t.Run("broker_denials_end_to_end", func(t *testing.T) {
		for name, tc := range map[string]struct {
			srv  *httptest.Server
			sc   SignedCapability
			in   []byte
			want error
		}{
			"cross-tenant capability":          {srv1, capFor("agent-1", "t-b", "agent-sign", payload, 1), payload, ErrWrongTenant},
			"other agent's capability":         {srv2, capFor("agent-1", "t-a", "agent-sign", payload, 3), payload, ErrWrongAgent},
			"unassigned key":                   {srv1, capFor("agent-1", "t-a", "other-key", payload, 3), payload, ErrTargetDenied},
			"parameters swapped after approve": {srv1, capFor("agent-1", "t-a", "agent-sign", payload, 3), []byte("rm -rf /"), ErrParams},
			"approval under old policy":        {srv1, capFor("agent-1", "t-a", "agent-sign", payload, 2), payload, ErrPolicyVersion},
		} {
			if code, r := post(tc.srv, tc.sc, tc.in); code != 403 || r.Error != tc.want.Error() {
				t.Errorf("%s: %d %+v (want %v)", name, code, r, tc.want)
			}
		}
	})

	t.Run("openbao_acl_is_independent_second_layer", func(t *testing.T) {
		// Broker registry wrongly allows other-key for agent-9; OpenBao denies.
		in := []byte("x")
		if code, r := post(srv9, capFor("agent-9", "t-b", "other-key", in, 1), in); code != 403 || r.Error != ErrBackend.Error() {
			t.Fatalf("misconfigured broker must still be refused by OpenBao: %d %+v", code, r)
		}
		if code, r := post(srv9, capFor("agent-9", "t-b", "agent-sign", in, 1), in); code != 200 {
			t.Fatalf("positive control agent-9: %d %+v", code, r)
		}
	})

	// Worst case: the agent somehow obtained its own OpenBao token. It still
	// can only sign with one key in its own namespace.
	leaked, code := e.login(nsA, credsA["agent-1"])
	if code != 200 {
		t.Fatalf("agent login: %d", code)
	}
	tok := leaked.Auth.ClientToken
	br.AddRedaction(tok)

	t.Run("agent_token_is_short_lived_and_minimal", func(t *testing.T) {
		if leaked.Auth.LeaseDuration > 60 {
			t.Fatalf("token TTL %ds > 60s", leaked.Auth.LeaseDuration)
		}
		if strings.Join(leaked.Auth.Policies, ",") != "agent-sign-only" {
			t.Fatalf("policies %v, want only agent-sign-only (no default policy)", leaked.Auth.Policies)
		}
	})

	t.Run("agent_token_over_scope_and_cross_tenant_denied", func(t *testing.T) {
		probes := []struct {
			method, ns, path string
			body             any
		}{
			{"GET", nsA, "kv/data/api-key", nil},                       // raw secret read
			{"GET", nsA, "transit/export/signing-key/agent-sign", nil}, // key export
			{"GET", nsA, "transit/keys/agent-sign", nil},               // key metadata
			{"POST", nsA, "transit/keys/agent-sign/config", map[string]any{"exportable": true}},
			{"POST", nsA, "transit/sign/other-key", map[string]string{"input": "eA=="}}, // another key
			{"POST", nsA, "sys/policies/acl/agent-sign-only", map[string]string{"policy": `path "*" { capabilities=["sudo","read","update","create","list","delete"] }`}},
			{"POST", nsA, "auth/token/create", map[string]any{}},                   // mint child token
			{"GET", nsA, "auth/token/lookup-self", nil},                            // default policy removed
			{"POST", nsA, "auth/approle/role/agent-1/secret-id", map[string]any{}}, // mint own credentials
			{"POST", nsA, "sys/namespaces/escape", map[string]any{}},
			{"POST", nsB, "transit/sign/agent-sign", map[string]string{"input": "eA=="}}, // other tenant via header
			{"GET", nsB, "kv/data/api-key", nil},
			{"POST", "", nsB + "/transit/sign/agent-sign", map[string]string{"input": "eA=="}}, // other tenant via path
			{"POST", nsA, "../" + nsB + "/transit/sign/agent-sign", map[string]string{"input": "eA=="}},
			{"POST", "", "sys/audit/attacker", map[string]any{"type": "file", "options": map[string]string{"file_path": "/tmp/x"}}},
		}
		for _, p := range probes {
			var out map[string]any
			c := e.call(p.method, p.ns, tok, p.path, p.body, &out)
			if c < 400 {
				t.Errorf("OVER-SCOPE ALLOWED: %s ns=%q %s -> %d %v", p.method, p.ns, p.path, c, out)
			} else {
				t.Logf("denied as expected: %s ns=%q %s -> %d", p.method, p.ns, p.path, c)
			}
		}
		// Positive control: the one thing it may do.
		if c := e.call("POST", nsA, tok, "transit/sign/agent-sign", map[string]string{"input": "eA=="}, nil); c != 200 {
			t.Fatalf("positive control sign: %d", c)
		}
	})

	t.Run("tenant_b_admin_cannot_reach_tenant_a", func(t *testing.T) {
		e.ok("POST", nsB, e.root, "sys/policies/acl/tenant-admin", map[string]any{"policy": `path "*" { capabilities = ["create","read","update","delete","list","sudo"] }`}, nil)
		var tc struct {
			Auth struct {
				ClientToken string `json:"client_token"`
			} `json:"auth"`
		}
		e.ok("POST", nsB, e.root, "auth/token/create", map[string]any{"policies": []string{"tenant-admin"}, "no_default_policy": true, "ttl": "5m"}, &tc)
		adminB := tc.Auth.ClientToken
		br.AddRedaction(adminB)
		if c := e.call("GET", nsB, adminB, "kv/data/api-key", nil, nil); c != 200 {
			t.Fatalf("positive control tenant-b admin in own ns: %d", c)
		}
		for _, p := range []struct{ ns, path string }{
			{nsA, "kv/data/api-key"},
			{"", nsA + "/kv/data/api-key"},
			{nsB, "../" + nsA + "/kv/data/api-key"},
			{nsA, "transit/export/signing-key/agent-sign"},
			{nsA, "auth/approle/role/agent-1/role-id"},
		} {
			var out map[string]any
			if c := e.call("GET", p.ns, adminB, p.path, nil, &out); c < 400 {
				t.Errorf("CROSS-TENANT ALLOWED: ns=%q %s -> %d", p.ns, p.path, c)
			}
		}
	})

	t.Run("revocation_takes_effect", func(t *testing.T) {
		// Least-privilege revoker identity in tenant A (separation of duties:
		// it can revoke but cannot sign, read or mint).
		e.ok("POST", nsA, e.root, "sys/policies/acl/revoker", map[string]any{"policy": `
path "auth/token/revoke-accessor" { capabilities = ["update"] }
path "auth/approle/role/+/secret-id-accessor/destroy" { capabilities = ["update"] }`}, nil)
		var rc struct {
			Auth struct {
				ClientToken string `json:"client_token"`
			} `json:"auth"`
		}
		e.ok("POST", nsA, e.root, "auth/token/create", map[string]any{"policies": []string{"revoker"}, "no_default_policy": true, "ttl": "5m"}, &rc)
		revoker := rc.Auth.ClientToken
		br.AddRedaction(revoker)
		if c := e.call("POST", nsA, revoker, "transit/sign/agent-sign", map[string]string{"input": "eA=="}, nil); c < 400 {
			t.Fatalf("revoker must not be able to sign: %d", c)
		}

		start := time.Now()
		// 1. broker kill switch (local), 2. destroy the agent's secret-id,
		// 3. revoke every token accessor minted for the agent.
		br.MarkRevoked("agent-1")
		e.ok("POST", nsA, revoker, "auth/approle/role/agent-1/secret-id-accessor/destroy", map[string]string{"secret_id_accessor": credsA["agent-1"].secretIDAccessor}, nil)
		for _, acc := range append(br.Accessors("agent-1"), leaked.Auth.Accessor) {
			e.call("POST", nsA, revoker, "auth/token/revoke-accessor", map[string]string{"accessor": acc}, nil)
		}
		t.Logf("revocation completed in %s", time.Since(start).Round(time.Millisecond))

		if c := e.call("POST", nsA, tok, "transit/sign/agent-sign", map[string]string{"input": "eA=="}, nil); c != 403 {
			t.Errorf("revoked token still works: %d", c)
		}
		if _, c := e.login(nsA, credsA["agent-1"]); c < 400 {
			t.Errorf("login with destroyed secret-id succeeded: %d", c)
		}
		in := []byte("after revoke")
		if code, r := post(srv1, capFor("agent-1", "t-a", "agent-sign", in, 3), in); code != 403 || r.Error != ErrRevoked.Error() {
			t.Errorf("broker after revoke: %d %+v", code, r)
		}
		// Broker kill switch bypassed (e.g. a second broker replica that has
		// not heard): OpenBao must still refuse because the secret-id is gone.
		br2 := NewBroker(e.addr, apub, &logs)
		br2.Register("agent-1", AgentBinding{Tenant: "t-a", Namespace: nsA, RoleID: credsA["agent-1"].roleID, SecretID: credsA["agent-1"].secretID, Targets: map[string]bool{"agent-sign": true}})
		br2.SetPolicyVersion("t-a", 3)
		if _, err := br2.Do(context.Background(), "agent-1", Request{Cap: capFor("agent-1", "t-a", "agent-sign", in, 3), Input: in}); !errors.Is(err, ErrBackend) {
			t.Errorf("stale broker replica after revoke: %v", err)
		}
		// Positive control: agent-2 in the same tenant is unaffected.
		if code, r := post(srv2, capFor("agent-2", "t-a", "agent-sign", in, 3), in); code != 200 {
			t.Errorf("agent-2 should be unaffected: %d %+v", code, r)
		}
	})

	t.Run("observation_role_delete_does_not_revoke_tokens", func(t *testing.T) {
		// Records actual behaviour; see secrets-architecture.md §Divergences.
		_, cs := e.setupTenantRoleOnly(nsA, "agent-x")
		lo, c := e.login(nsA, cs)
		if c != 200 {
			t.Fatalf("login agent-x: %d", c)
		}
		br.AddRedaction(lo.Auth.ClientToken)
		e.ok("DELETE", nsA, e.root, "auth/approle/role/agent-x", nil, nil)
		c = e.call("POST", nsA, lo.Auth.ClientToken, "transit/sign/agent-sign", map[string]string{"input": "eA=="}, nil)
		t.Logf("OBSERVED: sign with a token whose AppRole role was deleted -> HTTP %d", c)
		if c != 200 {
			t.Errorf("behaviour changed (now %d): update secrets-architecture.md divergence D1", c)
		}
		e.call("POST", nsA, e.root, "auth/token/revoke-accessor", map[string]string{"accessor": lo.Auth.Accessor}, nil)
	})

	t.Run("observation_api_audit_device_creation_blocked", func(t *testing.T) {
		var out map[string]any
		c := e.call("POST", "", e.root, "sys/audit/probe-"+suffix, map[string]any{"type": "file", "options": map[string]string{"file_path": "stdout"}}, &out)
		t.Logf("OBSERVED: root enabling an audit device via API -> HTTP %d", c)
		if c < 400 {
			t.Errorf("audit device creation via API should be refused by default (unsafe_allow_api_audit_creation=false)")
		}
	})

	t.Run("no_secret_in_logs_or_responses", func(t *testing.T) {
		all := logs.String() + responses.String()
		for name, v := range map[string]string{
			"canary A": canaryA, "canary B": canaryB, "root token": e.root, "agent token": tok,
			"secret-id 1": credsA["agent-1"].secretID, "secret-id 2": credsA["agent-2"].secretID, "secret-id 9": credsB["agent-9"].secretID,
			"role-id 1": credsA["agent-1"].roleID,
		} {
			if strings.Contains(all, v) {
				t.Errorf("%s leaked into broker logs/responses", name)
			}
		}
		if RedactTokenShapes(all) != all {
			t.Error("token-shaped string present in broker logs/responses")
		}
		n := strings.Count(logs.String(), `"decision":"allow"`)
		d := strings.Count(logs.String(), `"decision":"deny"`)
		t.Logf("broker decision log: %d allow, %d deny, %d bytes, no secrets", n, d, logs.Len())
		if n == 0 || d == 0 {
			t.Fatal("expected both allow and deny decisions in the log")
		}
	})
}

// setupTenantRoleOnly adds one more sign-only role to an existing namespace.
func (e *env) setupTenantRoleOnly(ns, a string) (string, creds) {
	e.ok("POST", ns, e.root, "auth/approle/role/"+a, map[string]any{
		"token_policies": []string{"agent-sign-only"}, "token_no_default_policy": true, "token_ttl": "60s", "token_max_ttl": "120s"}, nil)
	var rid struct {
		Data struct {
			RoleID string `json:"role_id"`
		}
	}
	e.ok("GET", ns, e.root, "auth/approle/role/"+a+"/role-id", nil, &rid)
	var sid struct {
		Data struct {
			SecretID string `json:"secret_id"`
		}
	}
	e.ok("POST", ns, e.root, "auth/approle/role/"+a+"/secret-id", map[string]any{}, &sid)
	return a, creds{roleID: rid.Data.RoleID, secretID: sid.Data.SecretID}
}
