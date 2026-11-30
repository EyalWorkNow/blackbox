package pool

import (
	"strings"
	"testing"
)

func TestAccountCodeIsBoundToItsSubjectAndKey(t *testing.T) {
	s := &Service{AccountKey: []byte(strings.Repeat("k", 32))}
	sub := "0b7f6c3e-8a51-4c2e-9d0a-1f2e3d4c5b6a"
	code := s.accountCode(sub)
	if !strings.HasPrefix(code, "bbu1."+sub+".") || s.accountSubject(code) != sub {
		t.Fatalf("round trip: %q", code)
	}
	other := &Service{AccountKey: []byte(strings.Repeat("x", 32))}
	flip := code[:len(code)-1] + map[bool]string{true: "1", false: "0"}[strings.HasSuffix(code, "0")]
	for name, c := range map[string]string{
		"bare subject":    "bbu1." + sub + ".",
		"no mac":          "bbu1." + sub,
		"flipped mac":     flip,
		"other key":       other.accountCode(sub),
		"swapped subject": "bbu1.1b7f6c3e-8a51-4c2e-9d0a-1f2e3d4c5b6a." + strings.Split(code, ".")[2],
		"wrong prefix":    strings.Replace(code, "bbu1.", "bbu2.", 1),
		"not a uuid":      "bbu1.x." + strings.Split(code, ".")[2],
	} {
		if got := s.accountSubject(c); got != "" {
			t.Errorf("%s accepted: %q", name, got)
		}
	}
	if (&Service{}).accountCode(sub) != "" || (&Service{}).accountSubject(code) != "" {
		t.Error("codes offered without a key")
	}
}

func TestAuditCSVRowNeutralisesFormulas(t *testing.T) {
	row := auditCSVRow(map[string]any{"occurred_at": "=HYPERLINK(1)", "action": "+x", "decision": "allow",
		"actor": map[string]any{"type": "user", "id": "@id"}, "target": map[string]any{"type": "-t", "id": "ok"}})
	for i, v := range row {
		if v != "" && strings.ContainsRune("=+-@", rune(v[0])) {
			t.Errorf("column %s starts with a formula character: %q", auditCSVHeader[i], v)
		}
	}
	if row[2] != "'+x" || row[4] != "" || row[8] != "ok" {
		t.Errorf("row %q", row)
	}
}
