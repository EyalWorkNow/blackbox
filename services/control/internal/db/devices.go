package db

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
)

// Device binding for key release (DESKTOP-PRODUCT).
//
// A device is the holder of one DPoP key. bb.devices.public_key stores the key's
// RFC 7638 canonical public JWK (the exact bytes whose SHA-256 is the JWK
// thumbprint, the DPoP "jkt"). Enrollment inserts a PENDING row (not ledgered:
// a pending device authorizes nothing). Approval, suspension and revocation go
// through Lifecycle.SetDeviceState, i.e. the revocation ledger.
//
// A device counts as approved only when its row says 'approved' AND the
// ledger's last device.state entry for it says 'approved'. Any 'revoked' (row or
// ledger) is final. A database row edited or restored outside the ledger can
// therefore not approve a device, and a rolled-back main database cannot
// un-revoke one while the ledger survives. Joint DB+ledger rollback is not
// detected here (no anchor check on this path; docs/security/rollback-resistance.md).

// Device states reported by DeviceState.
const (
	DeviceApproved  = "approved"
	DevicePending   = "pending"
	DeviceSuspended = "suspended"
	DeviceRevoked   = "revoked"
	DeviceUnknown   = "unknown" // no device with this key for this membership
)

// MaxDevicesPerMembership bounds enrollment (each request can add one row).
const MaxDevicesPerMembership = 20

// ErrTooManyDevices: the membership already has MaxDevicesPerMembership devices.
var ErrTooManyDevices = errors.New("db: too many devices for this membership")

// KeyThumbprint is the RFC 7638 thumbprint (base64url SHA-256) of a canonical public JWK.
func KeyThumbprint(canonicalJWK []byte) string {
	s := sha256.Sum256(canonicalJWK)
	return base64.RawURLEncoding.EncodeToString(s[:])
}

type deviceRow struct {
	ID, State string
}

// deviceVerdict combines the matching rows and the ledger facts about them.
// Anything unexpected is not approved.
func deviceVerdict(tenant string, rows []deviceRow, facts []ledger.Fact) string {
	if len(rows) == 0 {
		return DeviceUnknown
	}
	last := map[string]string{}
	for _, f := range facts {
		if f.Kind != ledger.DeviceState {
			continue
		}
		if f.TenantID != tenant {
			return DeviceRevoked // a fact from another tenant about this id: refuse
		}
		if last[f.TargetID] == DeviceRevoked {
			continue // permanent
		}
		last[f.TargetID] = f.Detail
	}
	approved, suspended := false, false
	for _, r := range rows {
		l := last[r.ID]
		switch {
		case r.State == DeviceRevoked || l == DeviceRevoked:
			return DeviceRevoked
		case r.State == DeviceSuspended || l == DeviceSuspended:
			suspended = true
		case r.State == DeviceApproved && l == DeviceApproved:
			approved = true
		}
	}
	switch {
	case suspended:
		return DeviceSuspended
	case approved:
		return DeviceApproved
	default:
		return DevicePending
	}
}

// DeviceState returns the effective state of membership's device whose key has
// thumbprint jkt (see the package comment above). Ledger unreachable → ErrAuthzPending.
func (l Lifecycle) DeviceState(ctx context.Context, tenant, membership, jkt string) (string, error) {
	if !uuidRe.MatchString(tenant) || !uuidRe.MatchString(membership) || jkt == "" {
		return "", errors.New("db: invalid device lookup")
	}
	var rows []deviceRow
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		rs, err := tx.Query(ctx, `SELECT id::text, public_key, state FROM bb.devices WHERE tenant_id = $1 AND membership_id = $2`, tenant, membership)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var r deviceRow
			var pub []byte
			if err := rs.Scan(&r.ID, &pub, &r.State); err != nil {
				return err
			}
			if KeyThumbprint(pub) == jkt {
				rows = append(rows, r)
			}
		}
		return rs.Err()
	})
	if err != nil {
		return "", mapLifecycleErr(err)
	}
	if len(rows) == 0 {
		return DeviceUnknown, nil
	}
	ids := make([]string, len(rows))
	for i, r := range rows {
		ids[i] = r.ID
	}
	_, facts, err := l.Ledger.TargetState(ctx, ids)
	if err != nil {
		return "", fmt.Errorf("%w: revocation authority: %v", ErrAuthzPending, err)
	}
	return deviceVerdict(tenant, rows, facts), nil
}

// EnrollDevice registers canonicalJWK as a device of membership (state 'pending',
// key_assurance 'software') or returns the existing device with that key.
func (l Lifecycle) EnrollDevice(ctx context.Context, tenant, membership string, canonicalJWK []byte) (id, state string, err error) {
	if !uuidRe.MatchString(tenant) || !uuidRe.MatchString(membership) || len(canonicalJWK) == 0 || len(canonicalJWK) > 4096 {
		return "", "", errors.New("db: invalid device enrollment")
	}
	err = l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		// Serialise enrollments of one membership (count + insert).
		if _, err := tx.Exec(ctx, `SELECT 1 FROM bb.memberships WHERE tenant_id = $1 AND id = $2 AND status = 'active' FOR UPDATE`, tenant, membership); err != nil {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM bb.devices WHERE tenant_id = $1 AND membership_id = $2`, tenant, membership).Scan(&n); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT id::text, state FROM bb.devices WHERE tenant_id = $1 AND membership_id = $2 AND public_key = $3 ORDER BY id LIMIT 1`,
			tenant, membership, canonicalJWK).Scan(&id, &state)
		if err == nil {
			return nil
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		if n >= MaxDevicesPerMembership {
			return ErrTooManyDevices
		}
		return tx.QueryRow(ctx, `INSERT INTO bb.devices (tenant_id, membership_id, public_key, key_assurance)
			SELECT $1, m.id, $3, 'software' FROM bb.memberships m WHERE m.tenant_id = $1 AND m.id = $2 AND m.status = 'active'
			RETURNING id::text, state`, tenant, membership, canonicalJWK).Scan(&id, &state)
	})
	if errors.Is(err, ErrTooManyDevices) {
		return "", "", err
	}
	if errors.Is(err, pgx.ErrNoRows) {
		return "", "", errors.New("db: membership not active")
	}
	return id, state, mapLifecycleErr(err)
}
