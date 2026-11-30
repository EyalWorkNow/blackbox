package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
)

// Membership is an ACTIVE membership, read under its own tenant's scope.
type Membership struct {
	TenantID     string `json:"tenant_id"`
	TenantSlug   string `json:"tenant_slug"`
	MembershipID string `json:"membership_id"`
	Role         string `json:"role"`
}

// IsAdmin: may manage the tenant's catalog, rooms, sharing and invitations.
func (m Membership) IsAdmin() bool { return m.Role == "owner" || m.Role == "admin" }

// Resolver maps a validated Principal to tenant memberships. The tenant of a
// request is derived ONLY from these memberships, never from headers, bodies
// or token claims (a header may only SELECT among them).
type Resolver struct {
	Pool   *pgxpool.Pool
	Scoper db.Scoper
}

// ErrNoMembership: the subject has no active membership in the selected tenant.
var ErrNoMembership = errors.New("auth: no active membership")

// SubjectID maps (iss, sub) to bb.subjects.id (created on first sight).
func (r Resolver) SubjectID(ctx context.Context, p Principal) (string, error) {
	var id string
	err := r.Pool.QueryRow(ctx, `SELECT bb.resolve_subject($1, $2)::text`, p.Issuer, p.Subject).Scan(&id)
	return id, err
}

// CandidateTenants returns tenant ids in which the subject has a membership
// row (any status). Ids only; status and role must be read in-tenant. The
// subject reaches pool.subject_tenant_ids only as a signed, transaction-bound
// principal assertion (db.Scoper.BindPrincipal), never as a parameter.
func (r Resolver) CandidateTenants(ctx context.Context, subjectID string) (out []string, err error) {
	err = pgx.BeginFunc(ctx, r.Pool, func(tx pgx.Tx) error {
		if err := r.Scoper.BindPrincipal(ctx, tx, db.Principal{SubjectID: subjectID}); err != nil {
			return err
		}
		rows, err := tx.Query(ctx, `SELECT t::text FROM pool.subject_tenant_ids() AS t`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[string])
		return err
	})
	return out, err
}

// Load reads the subject's active, ledger-created (DATA-06: created_seq set;
// pending rows are not memberships yet) membership inside an already tenant-scoped
// transaction and holds a share lock on it until that transaction ends. A
// concurrent suspension or removal of this membership (bb.apply_entry locks it
// FOR UPDATE) therefore waits for the request to finish, or — if it came first —
// the request sees the new status and is denied. Every change the request makes
// is thus ordered before the removal in the ledger, never after it.
func Load(ctx context.Context, tx pgx.Tx, tenantID, subjectID string) (Membership, error) {
	m := Membership{TenantID: tenantID}
	err := tx.QueryRow(ctx, `SELECT m.id::text, m.role, t.slug
		FROM bb.memberships m JOIN bb.tenants t ON t.id = m.tenant_id
		WHERE m.subject_id = $1 AND m.status = 'active' AND m.created_seq IS NOT NULL FOR SHARE OF m`, subjectID).Scan(&m.MembershipID, &m.Role, &m.TenantSlug)
	if errors.Is(err, pgx.ErrNoRows) {
		return m, ErrNoMembership
	}
	return m, err
}

// Memberships returns all active memberships of the subject, each read under
// its own tenant's scope.
func (r Resolver) Memberships(ctx context.Context, subjectID string) ([]Membership, error) {
	tenants, err := r.CandidateTenants(ctx, subjectID)
	if err != nil {
		return nil, err
	}
	out := []Membership{}
	for _, tid := range tenants {
		err := r.Scoper.InTenant(ctx, r.Pool, tid, func(tx pgx.Tx) error {
			m, err := Load(ctx, tx, tid, subjectID)
			if errors.Is(err, ErrNoMembership) {
				return nil
			}
			if err == nil {
				out = append(out, m)
			}
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("membership in %s: %w", tid, err)
		}
	}
	return out, nil
}
