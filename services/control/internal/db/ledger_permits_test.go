package db

import (
	"regexp"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
)

func TestLedgerPermits(t *testing.T) {
	const tn, as, m, g1, g2, d1, d2 = "t", "a", "m", "g1", "g2", "digest1", "digest2"
	now := time.Now()
	f := func(kind, target, detail string) ledger.Fact {
		return ledger.Fact{TenantID: tn, Kind: kind, TargetID: target, Detail: detail}
	}
	c1 := f(ledger.GrantCreate, g1, d1)
	c2 := f(ledger.GrantCreate, g2, d2)
	one := []grantCandidate{{ID: g1, Digest: d1}}
	two := []grantCandidate{{ID: g1, Digest: d1}, {ID: g2, Digest: d2}}
	past := ledger.Fact{TenantID: tn, Kind: ledger.GrantExpiry, TargetID: g1, Detail: "1"}
	for _, c := range []struct {
		name   string
		facts  []ledger.Fact
		grants []grantCandidate
		want   bool
	}{
		{"created", []ledger.Fact{c1}, one, true},
		{"no candidate grant", []ledger.Fact{c1}, nil, false},
		// DATA-05: a grant row without a matching ledger creation never authorizes.
		{"no create fact (row written outside the ledger)", nil, one, false},
		{"create fact for another grant only", []ledger.Fact{c2}, one, false},
		{"material differs from the recorded digest", []ledger.Fact{f(ledger.GrantCreate, g1, d2)}, one, false},
		{"duplicated creation", []ledger.Fact{c1, c1}, one, false},
		{"unledgered grant beside a ledgered one", []ledger.Fact{c2}, two, true},
		{"create after revoke stays revoked", []ledger.Fact{f(ledger.GrantRevoke, g1, ""), c1}, one, false},
		{"grant revoked", []ledger.Fact{c1, f(ledger.GrantRevoke, g1, "")}, one, false},
		{"one of two revoked", []ledger.Fact{c1, c2, f(ledger.GrantRevoke, g1, "")}, two, true},
		{"expiry in the past", []ledger.Fact{c1, past}, one, false},
		{"initial expiry in the past", []ledger.Fact{c1}, []grantCandidate{{ID: g1, Digest: d1, Expiry: now.Add(-time.Second).UnixMicro()}}, false},
		{"initial expiry in the future", []ledger.Fact{c1}, []grantCandidate{{ID: g1, Digest: d1, Expiry: now.Add(time.Hour).UnixMicro()}}, true},
		{"shortened below the initial expiry", []ledger.Fact{c1, past}, []grantCandidate{{ID: g1, Digest: d1, Expiry: now.Add(time.Hour).UnixMicro()}}, false},
		{"ledger expiry later than the initial one does not extend", []ledger.Fact{c1, f(ledger.GrantExpiry, g1, "99999999999999999")},
			[]grantCandidate{{ID: g1, Digest: d1, Expiry: now.Add(-time.Second).UnixMicro()}}, false},
		{"tombstoned", []ledger.Fact{c1, f(ledger.AssetTombstone, as, "")}, one, false},
		{"tombstoned then restored", []ledger.Fact{c1, f(ledger.AssetTombstone, as, ""), f(ledger.AssetRestore, as, "")}, one, true},
		{"purged is permanent", []ledger.Fact{c1, f(ledger.AssetTombstone, as, ""), f(ledger.AssetPurge, as, ""), f(ledger.AssetRestore, as, "")}, one, false},
		{"member suspended", []ledger.Fact{c1, f(ledger.MembershipState, m, "suspended")}, one, false},
		{"member reactivated", []ledger.Fact{c1, f(ledger.MembershipState, m, "suspended"), f(ledger.MembershipState, m, "active")}, one, true},
		{"tenant offboarded", []ledger.Fact{c1, f(ledger.TenantOffboard, tn, "")}, one, false},
		{"foreign tenant fact", []ledger.Fact{c1, {TenantID: "other", Kind: ledger.AssetHold, TargetID: as, Detail: "on"}}, one, false},
		{"foreign tenant creation", []ledger.Fact{{TenantID: "other", Kind: ledger.GrantCreate, TargetID: g1, Detail: d1}}, one, false},
		{"unknown kind", []ledger.Fact{c1, f("asset.teleport", as, "")}, one, false},
		{"hold does not deny access", []ledger.Fact{c1, f(ledger.AssetHold, as, "on")}, one, true},
		{"device state does not create or deny", []ledger.Fact{c1, f(ledger.DeviceState, "dev", "revoked")}, one, true},
		{"removed is permanent", []ledger.Fact{c1, f(ledger.MembershipState, m, "removed"), f(ledger.MembershipState, m, "active")}, one, false},
		{"adopted (pre-0006 row)", []ledger.Fact{f(ledger.GrantAdopt, g1, d1)}, one, true},
		{"adopted after the adoption window closed", []ledger.Fact{f(ledger.AdoptionClose, tn, ""), f(ledger.GrantAdopt, g1, d1)}, one, false},
		{"adopted before the window closed", []ledger.Fact{f(ledger.GrantAdopt, g1, d1), f(ledger.AdoptionClose, tn, "")}, one, true},
		{"created after the window closed", []ledger.Fact{f(ledger.AdoptionClose, tn, ""), c1}, one, true},
		{"created and adopted", []ledger.Fact{c1, f(ledger.GrantAdopt, g1, d1)}, one, false},
		{"shortest expiry wins", []ledger.Fact{c1, past, {TenantID: tn, Kind: ledger.GrantExpiry, TargetID: g1, Detail: "99999999999999999"}}, one, false},
	} {
		if got := ledgerPermits(c.facts, tn, as, m, c.grants, now); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}

// Expiry is judged against the time the caller passes (AccessAllowed passes the
// DATABASE clock). A skewed host clock is not an input.
func TestLedgerPermitsClock(t *testing.T) {
	dbNow := time.Date(2026, 11, 29, 12, 0, 0, 0, time.UTC)
	exp := dbNow.Add(-time.Microsecond).UnixMicro() // expired one µs ago by the DB clock
	c := []ledger.Fact{{TenantID: "t", Kind: ledger.GrantCreate, TargetID: "g", Detail: "d"}}
	g := []grantCandidate{{ID: "g", Digest: "d", Expiry: exp}}
	if ledgerPermits(c, "t", "a", "m", g, dbNow) {
		t.Fatal("expired by the DB clock must deny")
	}
	if !ledgerPermits(c, "t", "a", "m", g, dbNow.Add(-time.Hour)) {
		t.Fatal("control: an hour earlier it was valid")
	}
	if ledgerPermits(c, "t", "a", "m", []grantCandidate{{ID: "g", Digest: "d", Expiry: dbNow.UnixMicro()}}, dbNow) {
		t.Fatal("expiry equal to now must deny (strictly later required, like the SQL check)")
	}
}

// grantDigest must stay stable (ledger entries are permanent) and fit the
// ledger's closed detail alphabet.
func TestGrantDigest(t *testing.T) {
	exp := time.UnixMicro(1795000000123456)
	g := grantRow{ID: "00000000-0000-4000-8000-000000000002", Asset: "00000000-0000-4000-8000-000000000003",
		Membership: "00000000-0000-4000-8000-000000000004", Actions: []string{"view", "download", "view"}, Expires: &exp}
	const tn = "00000000-0000-4000-8000-000000000001"
	d := grantDigest(tn, g)
	if !regexp.MustCompile(`^[a-z0-9_]{32}$`).MatchString(d) {
		t.Fatalf("digest %q not in ^[a-z0-9_]{32}$", d)
	}
	h := g
	h.Actions = []string{"download", "view"}
	if grantDigest(tn, h) != d {
		t.Fatal("action order or duplicates must not change the digest")
	}
	for name, mut := range map[string]func(*grantRow){
		"asset":      func(x *grantRow) { x.Asset = "00000000-0000-4000-8000-000000000009" },
		"membership": func(x *grantRow) { x.Membership = "00000000-0000-4000-8000-000000000009" },
		"actions":    func(x *grantRow) { x.Actions = []string{"view"} },
		"expiry":     func(x *grantRow) { e := exp.Add(time.Microsecond); x.Expires = &e },
		"no expiry":  func(x *grantRow) { x.Expires = nil },
		"room":       func(x *grantRow) { x.Room = "00000000-0000-4000-8000-000000000009" },
		"policy":     func(x *grantRow) { x.Policy = "00000000-0000-4000-8000-000000000009" },
		"id":         func(x *grantRow) { x.ID = "00000000-0000-4000-8000-000000000009" },
	} {
		x := g
		mut(&x)
		if grantDigest(tn, x) == d {
			t.Errorf("changing %s must change the digest", name)
		}
	}
	if grantDigest("00000000-0000-4000-8000-000000000009", g) == d {
		t.Error("changing the tenant must change the digest")
	}
}
