//go:build integration

package main

import (
	"bufio"
	"context"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http/httptest"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"

	"github.com/EyalWorkNow/blackbox/services/control/internal/kascap"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

// The REAL desktop helper's catalog (services/bbhelper catalog(), DESK protected upload)
// against this control API (TLS, DPoP required): an owner, an auditor and a guest of one
// company, the guest also a member of a second company. For every user the helper must list
// exactly the companies /v1/me returns and, per company, exactly the documents GET
// /v1/assets returns to that user (the server's view predicate) — no global failure for
// guests or auditors, and no document the server would not list.
func TestPoolDesktopCatalogAgainstControl(t *testing.T) {
	e := setupE2E(t)
	if e.local == nil {
		t.Fatal("this test mints DPoP-bound tokens with the local issuer")
	}
	acme, ws := e.provision(t, "acme", "acme-admin")
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"}).str("id")
	e.newAsset(t, "acme-admin", ds, "deck.pdf", map[string]any{"classification": "confidential"})
	e.newAsset(t, "acme-admin", ds, "memo.pdf", map[string]any{"classification": "internal"})
	// More than one page (limit 100): the helper must follow next_cursor.
	for i := 0; i < 101; i++ {
		e.newAsset(t, "acme-admin", ds, fmt.Sprintf("bulk-%03d.pdf", i), map[string]any{"classification": "internal"})
	}
	e.addMember(t, acme, "acme-analyst", "auditor")
	e.addMember(t, acme, "investor-one", "guest")
	beta, bws := e.provision(t, "globex", "globex-admin")
	bds := e.do(t, "globex-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": bws, "name": "d"}).str("id")
	e.newAsset(t, "globex-admin", bds, "beta.pdf", map[string]any{"classification": "internal"})
	e.addMember(t, beta, "investor-one", "member")

	// What the server itself answers each user (bearer, before DPoP is switched on).
	users := []string{"acme-admin", "acme-analyst", "investor-one"}
	want := map[string]map[string][]string{} // user -> tenant -> sorted asset ids
	for _, u := range users {
		want[u] = map[string][]string{}
		for _, m := range e.do(t, u, "GET", "/v1/me", nil).body["memberships"].([]any) {
			tn := m.(map[string]any)["tenant_id"].(string)
			var got []string
			for path := "/v1/assets?limit=100"; path != ""; {
				r := e.do(t, u, "GET", path, nil, "X-BB-Tenant", tn)
				path = ""
				if r.status != 200 {
					break
				}
				for _, it := range r.items() {
					if it["lifecycle"] == "active" {
						got = append(got, it["id"].(string))
					}
				}
				if c := r.str("next_cursor"); c != "" {
					path = "/v1/assets?limit=100&cursor=" + url.QueryEscape(c)
				}
			}
			slices.Sort(got)
			want[u][tn] = got
		}
	}

	srv := httptest.NewTLSServer(Routes(quiet, e.svc.Register))
	defer srv.Close()
	e.svc.DPoP = &pool.DPoP{PublicURL: srv.URL, Replay: kascap.NewReplay(), MaxAge: time.Minute, Skew: 5 * time.Second}
	defer func() { e.svc.DPoP = nil }()
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	creds := map[string]map[string]string{}
	for _, u := range users {
		k := dpopKey(t)
		_ = k.Set(jwk.AlgorithmKey, jwa.ES256) // as the helper's own dpop.NewKey
		kj, _ := json.Marshal(k)
		creds[u] = map[string]string{"Key": string(kj),
			"Token": e.local.mint(t, e.local.key, u, map[string]any{"typ": "DPoP", "azp": "bb-desktop", "cnf": map[string]any{"jkt": jktOf(k)}})}
	}
	cj, _ := json.Marshal(creds)
	cmd := exec.CommandContext(context.Background(), "go", "test", "-count=1", "-tags", "poolcatalog", "-run", "TestCatalogAgainstControl", "-v", ".")
	cmd.Dir = "../../../bbhelper"
	cmd.Env = append(os.Environ(), "BB_IT_CONTROL="+srv.URL, "BB_IT_CA="+ca, "BB_IT_USERS="+string(cj))
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("helper catalog against the real control API failed: %v\n%s", err, out)
	}
	seen := 0
	sc := bufio.NewScanner(strings.NewReader(string(out)))
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		if strings.HasPrefix(sc.Text(), "TRANSPORT ") {
			t.Log(sc.Text())
		}
		rest, ok := strings.CutPrefix(sc.Text(), "CATALOG ")
		if !ok {
			continue
		}
		user, js, _ := strings.Cut(rest, " ")
		var res struct {
			Code    string
			Tenants []struct {
				TenantID string `json:"tenant_id"`
				Role     string
				Notice   string
				Assets   []struct{ ID string }
			}
		}
		if err := json.Unmarshal([]byte(js), &res); err != nil {
			t.Fatalf("%s: %v %s", user, err, js)
		}
		seen++
		if len(js) < 4096 {
			t.Logf("%s: %s", user, js)
		}
		if res.Code != "" {
			t.Errorf("%s: catalog failed globally with %s", user, res.Code)
			continue
		}
		if len(res.Tenants) != len(want[user]) {
			t.Errorf("%s: %d companies, server lists %d", user, len(res.Tenants), len(want[user]))
		}
		for _, tn := range res.Tenants {
			var got []string
			for _, a := range tn.Assets {
				got = append(got, a.ID)
			}
			slices.Sort(got)
			if user == "acme-admin" && tn.TenantID == acme && len(got) != 103 {
				t.Errorf("owner must see all 103 documents (two pages), got %d (notice %q)", len(got), tn.Notice)
			}
			if exp, ok := want[user][tn.TenantID]; !ok || (tn.Notice == "" && !slices.Equal(got, exp)) {
				t.Errorf("%s in %s (%s): helper %v, server %v, notice %q", user, tn.TenantID, tn.Role, got, exp, tn.Notice)
			}
		}
	}
	if seen != len(users) {
		t.Fatalf("helper printed %d catalogs:\n%s", seen, out)
	}
}
