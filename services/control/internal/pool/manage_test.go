package pool

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestAccountCodeIsBoundToItsIdentityKeyAndExpiry(t *testing.T) {
	s := &Service{AccountKey: []byte(strings.Repeat("k", 32))}
	iss, sub := "https://idp.example/realms/r", "0b7f6c3e-8a51-4c2e-9d0a-1f2e3d4c5b6a"
	now := time.Now()
	code := s.accountCode(iss, sub, now)
	p := strings.Split(code, ".")
	if gi, gs, ok := s.accountSubject(code, now); len(p) != 4 || !ok || gi != iss || gs != sub {
		t.Fatalf("round trip: %q -> %q %q %v", code, gi, gs, ok)
	}
	other := &Service{AccountKey: []byte(strings.Repeat("x", 32))}
	flip := code[:len(code)-1] + map[bool]string{true: "1", false: "0"}[strings.HasSuffix(code, "0")]
	later, _ := strconv.ParseInt(p[2], 10, 64)
	victim := strings.Split(s.accountCode(iss, "victim", now), ".")[1]
	for name, c := range map[string]string{
		"no mac":           "bbu1." + p[1] + "." + p[2],
		"flipped mac":      flip,
		"other key":        other.accountCode(iss, sub, now),
		"swapped identity": "bbu1." + victim + "." + p[2] + "." + p[3],
		"extended expiry":  "bbu1." + p[1] + "." + strconv.FormatInt(later+3600, 10) + "." + p[3],
		"wrong prefix":     strings.Replace(code, "bbu1.", "bbu2.", 1),
	} {
		if _, _, ok := s.accountSubject(c, now); ok {
			t.Errorf("%s accepted", name)
		}
	}
	if _, _, ok := s.accountSubject(code, now.Add(accountCodeTTL+time.Second)); ok {
		t.Error("expired code accepted")
	}
	if _, _, ok := s.accountSubject(s.accountCode(iss, sub, now.Add(48*time.Hour)), now); ok {
		t.Error("code expiring beyond the TTL accepted")
	}
	if (&Service{}).accountCode(iss, sub, now) != "" {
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
