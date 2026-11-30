//go:build integration

package db

import (
	"context"
	"errors"
	"fmt"
	"testing"
)

// Device binding for key release: enrollment is pending, approval and revocation
// go through the ledger, and only the ledger can approve.
func TestDeviceBinding(t *testing.T) {
	l := setupLifecycle(t)
	ctx := context.Background()
	a := l.a
	key := func(n int) []byte { return []byte(fmt.Sprintf(`{"crv":"P-256","kty":"EC","x":"x%d","y":"y"}`, n)) }
	state := func(mem string, k []byte) string {
		t.Helper()
		s, err := l.app.DeviceState(ctx, a.id, mem, KeyThumbprint(k))
		if err != nil {
			t.Fatal(err)
		}
		return s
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

	if _, err := l.app.SetDeviceState(ctx, a.id, id, "approved"); err != nil {
		t.Fatal(err)
	}
	if got := state(m, key(1)); got != DeviceApproved {
		t.Fatalf("approved via ledger: %s", got)
	}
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

	t.Run("bounded per membership", func(t *testing.T) {
		m2 := l.newMember(t, a.id)
		for i := 0; i < MaxDevicesPerMembership; i++ {
			if _, _, err := l.app.EnrollDevice(ctx, a.id, m2, key(100+i)); err != nil {
				t.Fatal(err)
			}
		}
		if _, _, err := l.app.EnrollDevice(ctx, a.id, m2, key(999)); !errors.Is(err, ErrTooManyDevices) {
			t.Fatalf("want ErrTooManyDevices, got %v", err)
		}
	})

	t.Run("removed membership cannot enroll", func(t *testing.T) {
		m3 := l.newMember(t, a.id)
		if _, err := l.app.SetMembershipStatus(ctx, a.id, m3, "removed"); err != nil {
			t.Fatal(err)
		}
		if _, _, err := l.app.EnrollDevice(ctx, a.id, m3, key(5)); err == nil {
			t.Fatal("removed membership enrolled a device")
		}
	})
}
