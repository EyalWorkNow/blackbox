//go:build !unix

package anchorwire

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// On non-Unix systems anchor configuration is refused outright (fail closed);
// the full configuration matrix runs on Linux/macOS (anchorwire_test.go).
func TestAnchorRefusedOnUnsupportedOS(t *testing.T) {
	p := filepath.Join(t.TempDir(), "worm.cred")
	if err := os.WriteFile(p, []byte("access_key_id=a\nsecret_access_key=b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	m := map[string]string{"X_ENV": "dev", "X_ROLLBACK_ANCHOR": "worm", "X_LEDGER_ID": "4b1f6c2e-0000-4000-8000-000000000001",
		"X_ANCHOR_WORM_BUCKET": "b", "X_ANCHOR_WORM_PREFIX": "ledger/4b1f6c2e-0000-4000-8000-000000000001/", "X_ANCHOR_WORM_CREDENTIALS_FILE": p}
	_, err := Load(func(k string) (string, bool) { v, ok := m[k]; return v, ok }, "X_", Reader)
	if err == nil || !strings.Contains(err.Error(), "unsupported on this OS") {
		t.Fatalf("want unsupported-OS refusal, got %v", err)
	}
	if _, err := readSecretFile(p); err == nil {
		t.Fatal("secret file accepted on an unsupported OS")
	}
}
