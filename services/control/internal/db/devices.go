package db

import (
	"context"
	"crypto/sha256"
	"encoding/base32"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
)

// Device binding for key release (DESKTOP-PRODUCT, migration 0010).
//
// A device is the holder of one DPoP key. bb.devices.public_key stores the key's
// RFC 7638 canonical public JWK (the exact bytes whose SHA-256 is the JWK
// thumbprint, the DPoP "jkt"). Enrollment inserts a PENDING row (not ledgered:
// a pending device authorizes nothing). Approval, suspension and revocation go
// through the revocation ledger.
//
// An approval's ledger detail is a digest of (tenant, device id, membership,
// owner issuer + subject, key thumbprint) — DeviceDigest, the same in SQL
// (bb.device_digest). A device counts as approved only when its row says
// 'approved' AND the ledger's last device.state entry for it is the digest
// recomputed from the row and the VERIFIED token identity. So a row edited,
// re-homed to another membership/key/person or restored outside the ledger
// cannot approve a device, and any 'revoked' (row or ledger) is final. Joint
// DB+ledger rollback is not detected here (no anchor check on this path).

// Device states reported by DeviceState.
const (
	DeviceApproved  = "approved"
	DevicePending   = "pending"
	DeviceSuspended = "suspended"
	DeviceRevoked   = "revoked"
	DeviceUnknown   = "unknown" // no device with this key for this membership
)

// MaxDevicesPerMembership bounds the pending + approved devices of one membership.
const MaxDevicesPerMembership = 20

var (
	// ErrTooManyDevices: the membership already has MaxDevicesPerMembership live devices.
	ErrTooManyDevices = errors.New("db: too many devices for this membership")
	// ErrMembershipInactive: the membership is suspended or removed.
	ErrMembershipInactive = errors.New("db: membership not active")
	// ErrSelfApproval: an administrator tried to approve their own device.
	ErrSelfApproval = errors.New("db: a device cannot be approved by its owner")
	digestRe        = regexp.MustCompile(`^[a-z2-7]{32}$`)
)

// KeyThumbprint is the RFC 7638 thumbprint (base64url SHA-256) of a canonical public JWK.
func KeyThumbprint(canonicalJWK []byte) string {
	s := sha256.Sum256(canonicalJWK)
	return base64.RawURLEncoding.EncodeToString(s[:])
}

// DeviceDigest binds an approval to the device's identity; bb.device_digest computes the same.
func DeviceDigest(tenant, id, membership, issuer, subject, jkt string) string {
	framed := func(s string) string { return strconv.Itoa(len(s)) + ":" + s }
	h := sha256.Sum256([]byte(strings.Join([]string{"device.v1", tenant, id, membership, framed(issuer), framed(subject), jkt}, "|")))
	return strings.ToLower(base32.StdEncoding.WithPadding(base32.NoPadding).EncodeToString(h[:20]))
}

type deviceRow struct {
	ID, State string
	Digest    string // DeviceDigest of the row with the identity being decided for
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
		case r.State == DeviceApproved && digestRe.MatchString(l) && l == r.Digest:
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
// thumbprint jkt, for the person (issuer, subject) of a verified token. Ledger
// unreachable → ErrAuthzPending.
func (l Lifecycle) DeviceState(ctx context.Context, tenant, membership, issuer, subject, jkt string) (string, error) {
	if !uuidRe.MatchString(tenant) || !uuidRe.MatchString(membership) || jkt == "" {
		return "", errors.New("db: invalid device lookup")
	}
	var rows []deviceRow
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		rs, err := tx.Query(ctx, `SELECT id::text, membership_id::text, public_key, state FROM bb.devices WHERE tenant_id = $1 AND membership_id = $2`, tenant, membership)
		if err != nil {
			return err
		}
		defer rs.Close()
		for rs.Next() {
			var r deviceRow
			var mem string
			var pub []byte
			if err := rs.Scan(&r.ID, &mem, &pub, &r.State); err != nil {
				return err
			}
			if KeyThumbprint(pub) == jkt {
				r.Digest = DeviceDigest(tenant, r.ID, mem, issuer, subject, jkt)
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
		var status string
		if err := tx.QueryRow(ctx, `SELECT status FROM bb.memberships WHERE tenant_id = $1 AND id = $2 FOR UPDATE`, tenant, membership).Scan(&status); err != nil {
			return err
		}
		if status != "active" {
			return ErrMembershipInactive
		}
		err := tx.QueryRow(ctx, `SELECT id::text, state FROM bb.devices WHERE tenant_id = $1 AND membership_id = $2 AND public_key = $3 ORDER BY id LIMIT 1`,
			tenant, membership, canonicalJWK).Scan(&id, &state)
		if err == nil || !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		var n int
		if err := tx.QueryRow(ctx, `SELECT count(*) FROM bb.devices WHERE tenant_id = $1 AND membership_id = $2 AND state IN ('pending', 'approved')`,
			tenant, membership).Scan(&n); err != nil {
			return err
		}
		if n >= MaxDevicesPerMembership {
			return ErrTooManyDevices
		}
		return tx.QueryRow(ctx, `INSERT INTO bb.devices (tenant_id, membership_id, public_key, key_assurance) VALUES ($1, $2, $3, 'software')
			RETURNING id::text, state`, tenant, membership, canonicalJWK).Scan(&id, &state)
	})
	switch {
	case errors.Is(err, ErrTooManyDevices), errors.Is(err, ErrMembershipInactive):
		return "", "", err
	case errors.Is(err, pgx.ErrNoRows):
		return "", "", ErrMembershipInactive
	}
	return id, state, mapLifecycleErr(err)
}

// DeviceInfo is one row of the administrator's device listing.
type DeviceInfo struct {
	ID         string    `json:"device_id"`
	Membership string    `json:"membership_id"`
	Issuer     string    `json:"issuer"`
	Subject    string    `json:"subject"`
	KeyID      string    `json:"key_thumbprint"`
	EnrolledAt time.Time `json:"enrolled_at"`
	Row        string    `json:"row_state"` // what bb.devices says
	State      string    `json:"state"`     // effective (row AND ledger agree)
}

// MaxDevicePage bounds one page of ListDevices.
const MaxDevicePage = 200

// ListDevices lists one page of the tenant's devices (ordered by device id, starting after
// `after`, at most limit ≤ MaxDevicePage) with owner identity and effective state.
func (l Lifecycle) ListDevices(ctx context.Context, tenant, after string, limit int) ([]DeviceInfo, error) {
	var out []DeviceInfo
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		var err error
		out, err = l.listDeviceRows(ctx, tx, tenant, after, limit)
		return err
	})
	if err != nil {
		return nil, mapLifecycleErr(err)
	}
	return l.deviceVerdicts(ctx, tenant, out)
}

// ListDevicesTx is ListDevices inside the caller's transaction (scoped to
// tenant): no second database connection is taken from the pool.
func (l Lifecycle) ListDevicesTx(ctx context.Context, tx pgx.Tx, tenant, after string, limit int) ([]DeviceInfo, error) {
	out, err := l.listDeviceRows(ctx, tx, tenant, after, limit)
	if err != nil {
		return nil, mapLifecycleErr(err)
	}
	return l.deviceVerdicts(ctx, tenant, out)
}

func (l Lifecycle) listDeviceRows(ctx context.Context, tx pgx.Tx, tenant, after string, limit int) ([]DeviceInfo, error) {
	if !uuidRe.MatchString(tenant) || (after != "" && !uuidRe.MatchString(after)) || limit < 1 || limit > MaxDevicePage {
		return nil, errors.New("db: invalid device listing")
	}
	if after == "" {
		after = "00000000-0000-0000-0000-000000000000"
	}
	var out []DeviceInfo
	rs, err := tx.Query(ctx, `SELECT d.id::text, d.membership_id::text, i.issuer, i.subject, d.public_key, d.enrolled_at, d.state
		FROM bb.devices d CROSS JOIN LATERAL bb.grantee(d.membership_id) i WHERE d.tenant_id = $1 AND d.id > $2::uuid ORDER BY d.id LIMIT $3`, tenant, after, limit)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	for rs.Next() {
		var d DeviceInfo
		var pub []byte
		if err := rs.Scan(&d.ID, &d.Membership, &d.Issuer, &d.Subject, &pub, &d.EnrolledAt, &d.Row); err != nil {
			return nil, err
		}
		d.KeyID = KeyThumbprint(pub)
		out = append(out, d)
	}
	return out, rs.Err()
}

// deviceVerdicts sets each device's effective state from the revocation ledger.
func (l Lifecycle) deviceVerdicts(ctx context.Context, tenant string, out []DeviceInfo) ([]DeviceInfo, error) {
	if len(out) == 0 {
		return out, nil
	}
	ids := make([]string, len(out))
	for i, d := range out {
		ids[i] = d.ID
	}
	_, facts, err := l.Ledger.TargetState(ctx, ids)
	if err != nil {
		return nil, fmt.Errorf("%w: revocation authority: %v", ErrAuthzPending, err)
	}
	for i, d := range out {
		r := deviceRow{ID: d.ID, State: d.Row, Digest: DeviceDigest(tenant, d.ID, d.Membership, d.Issuer, d.Subject, d.KeyID)}
		var own []ledger.Fact
		for _, f := range facts {
			if f.TargetID == d.ID {
				own = append(own, f)
			}
		}
		out[i].State = deviceVerdict(tenant, []deviceRow{r}, own)
	}
	return out, nil
}

// TenantAdmin returns the membership of (issuer, subject) in tenant if it is an
// active owner/admin AND the ledger backs it (VerifyActor, DATA-06: one
// membership.create/adopt bound to this person and THIS role, not removed or
// suspended, tenant not offboarded). A role edited in the main database
// therefore never makes an administrator. "" means not an administrator.
func (l Lifecycle) TenantAdmin(ctx context.Context, tenant, issuer, subject string) (string, error) {
	if !uuidRe.MatchString(tenant) {
		return "", errors.New("db: invalid tenant")
	}
	var mem string
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT m.id::text FROM bb.memberships m WHERE m.tenant_id = $1 AND m.subject_id = bb.lookup_subject($2, $3)
			AND m.status = 'active' AND m.role IN ('owner', 'admin')`, tenant, issuer, subject).Scan(&mem)
		if errors.Is(err, pgx.ErrNoRows) {
			mem = ""
			return nil
		}
		if err != nil {
			return err
		}
		return l.VerifyActorTx(ctx, tx, tenant, issuer, subject, mem)
	})
	switch {
	case errors.Is(err, ErrActorNotLedgered):
		return "", nil
	case err != nil:
		return "", mapLifecycleErr(err)
	}
	return mem, nil
}

// ApproveDevice ledgers an approval bound to the device's current identity. The
// approver (an administrator's membership) may not own the device.
func (l Lifecycle) ApproveDevice(ctx context.Context, tenant, device, approverMembership string) (string, error) {
	if !uuidRe.MatchString(tenant) || !uuidRe.MatchString(device) {
		return "", errors.New("db: invalid device")
	}
	var digest, owner string
	err := l.Sc.InTenant(ctx, l.Pool, tenant, func(tx pgx.Tx) error {
		var pub []byte
		var iss, sub string
		if err := tx.QueryRow(ctx, `SELECT d.membership_id::text, d.public_key, i.issuer, i.subject
			FROM bb.devices d CROSS JOIN LATERAL bb.grantee(d.membership_id) i WHERE d.tenant_id = $1 AND d.id = $2`, tenant, device).Scan(&owner, &pub, &iss, &sub); err != nil {
			return err
		}
		digest = DeviceDigest(tenant, device, owner, iss, sub, KeyThumbprint(pub))
		return nil
	})
	if errors.Is(err, pgx.ErrNoRows) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", mapLifecycleErr(err)
	}
	if owner == approverMembership {
		return "", ErrSelfApproval
	}
	// The database re-checks the digest against the row under the lock (bb.apply_kind, 0010).
	return l.Op(ctx, tenant, ledger.DeviceState, device, digest)
}
