package tdfcheck

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The validation code below the header must be byte-identical to bbhelper's
// profile package: one scheme, two copies (separate modules), never two schemes.
func TestSameSchemeAsBBHelper(t *testing.T) {
	ours, err := os.ReadFile("tdfcheck.go")
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := os.ReadFile("../../../bbhelper/internal/profile/profile.go")
	if err != nil {
		t.Fatal(err)
	}
	cut := func(b []byte) string {
		s := string(b)
		i := strings.Index(s, "// Namespace is the dev attribute namespace")
		if i < 0 {
			t.Fatal("marker missing")
		}
		return s[i:]
	}
	if cut(ours) != cut(theirs) {
		t.Fatal("tdfcheck differs from services/bbhelper/internal/profile: copy it again (same scheme, same checks)")
	}
	if !regexp.MustCompile(`Namespace = "https://blackbox.local"`).MatchString(string(ours)) {
		t.Fatal("namespace changed")
	}
}
