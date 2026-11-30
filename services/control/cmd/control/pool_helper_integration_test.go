//go:build integration

package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"

	"github.com/EyalWorkNow/blackbox/services/control/internal/kascap"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

// The REAL desktop helper (services/bbhelper upload() + download(), PR #37)
// against this control API: TLS, DPoP required, real PostgreSQL, ledger and
// RustFS, the suite's OIDC issuer. Runs the helper's test (build tag
// poolhelper) as a subprocess with the server's coordinates.
func TestPoolDesktopHelperAgainstControl(t *testing.T) {
	e := setupE2E(t)
	e.setupUploads(t)
	acme, ws := e.provision(t, "acme", "acme-admin")
	e.opaque(t, acme)
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"}).str("id")
	asset := e.newAsset(t, "acme-admin", ds, "deck.pdf", map[string]any{"classification": "confidential"})["id"].(string)

	srv := httptest.NewTLSServer(Routes(quiet, e.svc.Register))
	defer srv.Close()
	e.svc.DPoP = &pool.DPoP{PublicURL: srv.URL, Replay: kascap.NewReplay(), MaxAge: time.Minute, Skew: 5 * time.Second}
	defer func() { e.svc.DPoP = nil }()

	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(ca, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	key, err := jwk.FromRaw(ek)
	if err != nil {
		t.Fatal(err)
	}
	_ = key.Set(jwk.AlgorithmKey, jwa.ES256) // as the helper's own dpop.NewKey
	kj, _ := json.Marshal(key)
	kf := filepath.Join(dir, "key.jwk")
	if err := os.WriteFile(kf, kj, 0o600); err != nil {
		t.Fatal(err)
	}
	tok := e.local.mint(t, e.local.key, "acme-admin", map[string]any{"typ": "DPoP", "azp": "bb-desktop", "cnf": map[string]any{"jkt": jktOf(key)},
		"amr": []string{"pwd", "otp"}})

	cmd := exec.CommandContext(context.Background(), "go", "test", "-count=1", "-tags", "poolhelper", "-run", "TestHelperAgainstControl", "-v", ".")
	cmd.Dir = "../../../bbhelper"
	cmd.Env = append(os.Environ(), "BB_IT_CONTROL="+srv.URL, "BB_IT_CA="+ca, "BB_IT_KEY="+kf, "BB_IT_TOKEN="+tok,
		"BB_IT_TENANT="+acme, "BB_IT_ASSET="+asset, "BB_IT_KAS="+testKAS, "BB_HELPER_DEBUG=1")
	out, err := cmd.CombinedOutput()
	t.Logf("bbhelper: %s", strings.TrimSpace(string(out)))
	if err != nil {
		t.Fatalf("the desktop helper against the real control API failed: %v", err)
	}
	if !strings.Contains(string(out), "--- PASS: TestHelperAgainstControl") {
		t.Fatal("helper test did not run")
	}
	e.svc.DPoP = nil // the suite's own client below uses bearer tokens
	vs := e.do(t, "acme-admin", "GET", "/v1/assets/"+asset+"/versions", nil)
	if items := vs.items(); len(items) != 1 || items[0]["state"] != "available" {
		t.Fatalf("versions after the helper upload %s", vs.raw)
	}
}
