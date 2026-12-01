//go:build !windows

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestNeedSecretFiles: outside dev/test a key in the environment is refused (it must come from <KEY>_FILE,
// a 0600 file of this user); dev/test keep the inline value; both at once and a group-readable file are refused.
func TestNeedSecretFiles(t *testing.T) {
	dir := t.TempDir()
	key := strings.Repeat("ab", 32)
	good := filepath.Join(dir, "scope.key")
	loose := filepath.Join(dir, "loose.key")
	_ = os.WriteFile(good, []byte(key+"\n"), 0o600)
	_ = os.WriteFile(loose, []byte(key), 0o644)
	for _, c := range []struct {
		name, env, inline, file, want string
	}{
		{"prod inline refused", "prod", key, "", "must be given as BBKD_SCOPE_KEY_FILE"},
		{"unset env is prod", "", key, "", "must be given as BBKD_SCOPE_KEY_FILE"},
		{"prod file", "prod", "", good, ""},
		{"dev inline", "dev", key, "", ""},
		{"both refused", "dev", key, good, "not both"},
		{"loose file refused", "prod", "", loose, "chmod 600"},
	} {
		t.Run(c.name, func(t *testing.T) {
			t.Setenv("BBKD_ENV", c.env)
			t.Setenv("BBKD_SCOPE_KEY", c.inline)
			t.Setenv("BBKD_SCOPE_KEY_FILE", c.file)
			m, err := need("BBKD_SCOPE_KEY")
			switch {
			case c.want == "" && (err != nil || m["BBKD_SCOPE_KEY"] != key):
				t.Fatalf("got %v %v, want the key", m, err)
			case c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)):
				t.Fatalf("err=%v, want %q", err, c.want)
			}
		})
	}
}
