package pool

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAccountCodeIsBoundToItsSubjectKeyAndExpiry(t *testing.T) {
	s := &Service{AccountKey: []byte(strings.Repeat("k", 32))}
	sub := "0b7f6c3e-8a51-4c2e-9d0a-1f2e3d4c5b6a"
	now := time.Now()
	code := s.accountCode(sub, now)
	p := strings.Split(code, ".")
	if len(p) != 4 || p[1] != sub || s.accountSubject(code, now) != sub {
		t.Fatalf("round trip: %q", code)
	}
	other := &Service{AccountKey: []byte(strings.Repeat("x", 32))}
	flip := code[:len(code)-1] + map[bool]string{true: "1", false: "0"}[strings.HasSuffix(code, "0")]
	later, _ := strconv.ParseInt(p[2], 10, 64)
	for name, c := range map[string]string{
		"bare subject":    "bbu1." + sub + ".",
		"no mac":          "bbu1." + sub + "." + p[2],
		"flipped mac":     flip,
		"other key":       other.accountCode(sub, now),
		"swapped subject": "bbu1.1b7f6c3e-8a51-4c2e-9d0a-1f2e3d4c5b6a." + p[2] + "." + p[3],
		"extended expiry": "bbu1." + sub + "." + strconv.FormatInt(later+3600, 10) + "." + p[3],
		"wrong prefix":    strings.Replace(code, "bbu1.", "bbu2.", 1),
		"not a uuid":      "bbu1.x." + p[2] + "." + p[3],
	} {
		if got := s.accountSubject(c, now); got != "" {
			t.Errorf("%s accepted: %q", name, got)
		}
	}
	if s.accountSubject(code, now.Add(accountCodeTTL+time.Second)) != "" {
		t.Error("expired code accepted")
	}
	if s.accountSubject(s.accountCode(sub, now.Add(48*time.Hour)), now) != "" {
		t.Error("code expiring beyond the TTL accepted")
	}
	if (&Service{}).accountCode(sub, now) != "" || (&Service{}).accountSubject(code, now) != "" {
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
