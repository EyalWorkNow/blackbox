//go:build integration

package db

import (
	"context"
	"errors"
	"fmt"
	"testing"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
)

// Device binding for key release: enrollment is pending, approval and revocation
// go through the ledger, and only the ledger can approve.
func TestDeviceBinding(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	key := func(n int) []byte { return []byte(fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"x%d","y":"y"}`, n)) }
	who := func(mem string) (iss, sub string) {
		t.Helper()
		l.query(t, a.id, []any{&iss, &sub}, `SELECT i.issuer, i.subject FROM bb.grantee($1::uuid) i`, mem)
		return
	}
	state := func(mem string, k []byte) string {
		t.Helper()
		iss, sub := who(mem)
		s, err := l.app.DeviceState(ctx, a.id, mem, iss, sub, KeyThumbprint(k))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	admin, err := l.app.CreateMembership(ctx, a.id, MembershipSpec{Issuer: memIss, Subject: "admin-" + randHex(6), Role: "admin"})
	if err != nil {
		t.Fatal(err)
	}

	m := l.newMember(t, a.id)
	if got := state(m, key(1)); got != DeviceUnknown {
		t.Fatalf("before enrollment: %s", got)
	}
	id, st, err := l.app.EnrollDevice(ctx, a.id, m, key(1))
	if err != nil || st != "pending" {
		t.Fatalf("enroll: %s %s %v", id, st, err)
	}
	if id2, _, err := l.app.EnrollDevice(ctx, a.id, m, key(1)); err != nil || id2 != id {
		t.Fatalf("re-enrolling the same key must return the same device: %s %v", id2, err)
	}
	if got := state(m, key(1)); got != DevicePending {
		t.Fatalf("enrolled: %s", got)
	}
	if got := state(l.newMember(t, a.id), key(1)); got != DeviceUnknown {
		t.Fatalf("another membership with the same key: %s", got)
	}

	t.Run("a row approved outside the ledger does not approve", func(t *testing.T) {
		l.asSuper(t, `ALTER TABLE bb.devices DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.devices SET state='approved' WHERE id='%s'`, id),
			`ALTER TABLE bb.devices ENABLE TRIGGER USER`)
		if got := state(m, key(1)); got != DevicePending {
			t.Fatalf("forged approval: %s", got)
		}
		l.asSuper(t, `ALTER TABLE bb.devices DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.devices SET state='pending' WHERE id='%s'`, id),
			`ALTER TABLE bb.devices ENABLE TRIGGER USER`)
	})

	if _, err := l.app.SetDeviceState(ctx, a.id, id, "approved"); err == nil {
		t.Fatal("a plain 'approved' (no digest) was accepted")
	}
	if _, err := l.app.Op(ctx, a.id, ledger.DeviceState, id, DeviceDigest(a.id, id, admin, "x", "y", KeyThumbprint(key(1)))); err == nil {
		t.Fatal("an approval digest that does not match the row was accepted")
	}
	if _, err := l.app.ApproveDevice(ctx, a.id, id, m); !errors.Is(err, ErrSelfApproval) {
		t.Fatalf("self-approval: %v", err)
	}
	if _, err := l.app.ApproveDevice(ctx, a.id, id, admin); err != nil {
		t.Fatal(err)
	}
	if got := state(m, key(1)); got != DeviceApproved {
		t.Fatalf("approved via ledger: %s", got)
	}
	ds, err := l.app.ListDevices(ctx, a.id, "", MaxDevicePage)
	if err != nil || len(ds) == 0 {
		t.Fatalf("list: %v", err)
	}
	var listed *DeviceInfo
	for i := range ds {
		if ds[i].ID == id {
			listed = &ds[i]
		}
	}
	if listed == nil || listed.State != DeviceApproved || listed.KeyID != KeyThumbprint(key(1)) || listed.Membership != m || listed.Subject == "" {
		t.Fatalf("listing: %+v", listed)
	}

	t.Run("an approved id re-homed to another membership is not approved there", func(t *testing.T) {
		m2 := l.newMember(t, a.id)
		l.asSuper(t, `ALTER TABLE bb.devices DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.devices SET membership_id='%s' WHERE id='%s'`, m2, id),
			`ALTER TABLE bb.devices ENABLE TRIGGER USER`)
		if got := state(m2, key(1)); got != DevicePending {
			t.Fatalf("re-homed approved device: %s", got)
		}
		l.asSuper(t, `ALTER TABLE bb.devices DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.devices SET membership_id='%s' WHERE id='%s'`, m, id),
			`ALTER TABLE bb.devices ENABLE TRIGGER USER`)
		if got := state(m, key(1)); got != DeviceApproved {
			t.Fatalf("restored: %s", got)
		}
	})
	t.Run("another person behind the same membership is not approved", func(t *testing.T) {
		iss, _ := who(m)
		if s, err := l.app.DeviceState(ctx, a.id, m, iss, "someone-else", KeyThumbprint(key(1))); err != nil || s != DevicePending {
			t.Fatalf("other subject: %s %v", s, err)
		}
	})
	if _, err := l.app.SetDeviceState(ctx, a.id, id, "revoked"); err != nil {
		t.Fatal(err)
	}
	if got := state(m, key(1)); got != DeviceRevoked {
		t.Fatalf("revoked: %s", got)
	}
	t.Run("a restored row cannot un-revoke (ledger)", func(t *testing.T) {
		l.asSuper(t, `ALTER TABLE bb.devices DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.devices SET state='approved' WHERE id='%s'`, id),
			`ALTER TABLE bb.devices ENABLE TRIGGER USER`)
		if got := state(m, key(1)); got != DeviceRevoked {
			t.Fatalf("restored row: %s", got)
		}
	})
	if _, _, err := l.app.EnrollDevice(ctx, a.id, m, key(1)); err != nil {
		t.Fatal(err)
	}
	if got := state(m, key(1)); got != DeviceRevoked {
		t.Fatalf("re-enrolling a revoked key must not reset it: %s", got)
	}

	t.Run("administrator check (ledger-verified role, DATA-06 VerifyActor)", func(t *testing.T) {
		iss, sub := who(m)
		if got, err := l.app.TenantAdmin(ctx, a.id, iss, sub); err != nil || got != "" {
			t.Fatalf("plain member is not an admin: %q %v", got, err)
		}
		iss, sub = who(admin)
		if got, err := l.app.TenantAdmin(ctx, a.id, iss, sub); err != nil || got != admin {
			t.Fatalf("ledgered admin: %q %v", got, err)
		}
		// A DBA promotes a member to admin in the main database: not an administrator.
		esc := l.newMember(t, a.id)
		l.asSuper(t, `ALTER TABLE bb.memberships DISABLE TRIGGER USER`,
			fmt.Sprintf(`UPDATE bb.memberships SET role='admin' WHERE id='%s'`, esc),
			`ALTER TABLE bb.memberships ENABLE TRIGGER USER`)
		ei, es := who(esc)
		if got, err := l.app.TenantAdmin(ctx, a.id, ei, es); err != nil || got != "" {
			t.Fatalf("DB-escalated admin accepted: %q %v", got, err)
		}
		if _, err := l.app.SetMembershipStatus(ctx, a.id, admin, "suspended"); err != nil {
			t.Fatal(err)
		}
		if got, _ := l.app.TenantAdmin(ctx, a.id, iss, sub); got != "" {
			t.Fatal("suspended admin still an admin")
		}
	})

	t.Run("listing pages by device id", func(t *testing.T) {
		for i := 0; i < 3; i++ {
			if _, _, err := l.app.EnrollDevice(ctx, a.id, m, key(50+i)); err != nil {
				t.Fatal(err)
			}
		}
		all, err := l.app.ListDevices(ctx, a.id, "", MaxDevicePage)
		if err != nil || len(all) < 4 {
			t.Fatalf("all: %d %v", len(all), err)
		}
		var paged []DeviceInfo
		after := ""
		for {
			p, err := l.app.ListDevices(ctx, a.id, after, 1)
			if err != nil {
				t.Fatal(err)
			}
			if len(p) == 0 {
				break
			}
			paged = append(paged, p...)
			after = p[len(p)-1].ID
		}
		if len(paged) != len(all) || paged[0].ID != all[0].ID {
			t.Fatalf("paging returned %d of %d", len(paged), len(all))
		}
		if _, err := l.app.ListDevices(ctx, a.id, "", MaxDevicePage+1); err == nil {
			t.Fatal("oversized page accepted")
		}
	})

	t.Run("bounded per membership (revoked devices do not count)", func(t *testing.T) {
		m2 := l.newMember(t, a.id)
		for i := 0; i < MaxDevicesPerMembership; i++ {
			if _, _, err := l.app.EnrollDevice(ctx, a.id, m2, key(100+i)); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := l.app.EnrollDevice(ctx, a.id, m2, key(999)); !errors.Is(err, ErrTooManyDevices) {
			t.Fatalf("want ErrTooManyDevices, got %v", err)
		}
		var first string
		l.query(t, a.id, []any{&first}, `SELECT id::text FROM bb.devices WHERE membership_id=$1 ORDER BY enrolled_at, id LIMIT 1`, m2)
		if _, err := l.app.SetDeviceState(ctx, a.id, first, "revoked"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := l.app.EnrollDevice(ctx, a.id, m2, key(999)); err != nil {
			t.Fatalf("after revoking one, enrollment must fit again: %v", err)
		}
	})

	t.Run("removed membership cannot enroll", func(t *testing.T) {
		m3 := l.newMember(t, a.id)
		if _, err := l.app.SetMembershipStatus(ctx, a.id, m3, "removed"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := l.app.EnrollDevice(ctx, a.id, m3, key(5)); !errors.Is(err, ErrMembershipInactive) {
			t.Fatalf("removed membership: %v", err)
		}
	})
}
