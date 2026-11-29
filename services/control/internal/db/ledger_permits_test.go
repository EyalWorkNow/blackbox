package db

import (
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
)

func TestLedgerPermits(t *testing.T) {
	const tn, as, m, g1, g2 = "t", "a", "m", "g1", "g2"
	now := time.Now()
	f := func(kind, target, detail string) ledger.Fact {
		return ledger.Fact{TenantID: tn, Kind: kind, TargetID: target, Detail: detail}
	}
	past := ledger.Fact{TenantID: tn, Kind: ledger.GrantExpiry, TargetID: g1, Detail: "1"}
	for _, c := range []struct {
		name   string
		facts  []ledger.Fact
		grants []string
		want   bool
	}{
		{"no facts", nil, []string{g1}, true},
		{"no candidate grant", nil, nil, false},
		{"grant revoked", []ledger.Fact{f(ledger.GrantRevoke, g1, "")}, []string{g1}, false},
		{"one of two revoked", []ledger.Fact{f(ledger.GrantRevoke, g1, "")}, []string{g1, g2}, true},
		{"expiry in the past", []ledger.Fact{past}, []string{g1}, false},
		{"tombstoned", []ledger.Fact{f(ledger.AssetTombstone, as, "")}, []string{g1}, false},
		{"tombstoned then restored", []ledger.Fact{f(ledger.AssetTombstone, as, ""), f(ledger.AssetRestore, as, "")}, []string{g1}, true},
		{"purged is permanent", []ledger.Fact{f(ledger.AssetTombstone, as, ""), f(ledger.AssetPurge, as, ""), f(ledger.AssetRestore, as, "")}, []string{g1}, false},
		{"member suspended", []ledger.Fact{f(ledger.MembershipState, m, "suspended")}, []string{g1}, false},
		{"member reactivated", []ledger.Fact{f(ledger.MembershipState, m, "suspended"), f(ledger.MembershipState, m, "active")}, []string{g1}, true},
		{"tenant offboarded", []ledger.Fact{f(ledger.TenantOffboard, tn, "")}, []string{g1}, false},
		{"foreign tenant fact", []ledger.Fact{{TenantID: "other", Kind: ledger.AssetHold, TargetID: as, Detail: "on"}}, []string{g1}, false},
		{"unknown kind", []ledger.Fact{f("asset.teleport", as, "")}, []string{g1}, false},
		{"hold does not deny access", []ledger.Fact{f(ledger.AssetHold, as, "on")}, []string{g1}, true},
		{"removed is permanent", []ledger.Fact{f(ledger.MembershipState, m, "removed"), f(ledger.MembershipState, m, "active")}, []string{g1}, false},
		{"shortest expiry wins", []ledger.Fact{past, {TenantID: tn, Kind: ledger.GrantExpiry, TargetID: g1, Detail: "99999999999999999"}}, []string{g1}, false},
	} {
		if got := ledgerPermits(c.facts, tn, as, m, c.grants, now); got != c.want {
			t.Errorf("%s: got %v want %v", c.name, got, c.want)
		}
	}
}
