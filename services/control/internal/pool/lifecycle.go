package pool

import (
	"context"
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
)

// Tracked changes (DATA-04). Each handler authorizes and resolves its targets
// in the request transaction and writes its audit.event, then queues the change
// with a.track; the wrapper applies it in the SAME transaction through
// db.Lifecycle.CheckTx + OpTx (ledger receipt), and the continuation
// (a.andThen) only reads the result for the response. bb_app has no UPDATE on
// any tracked column, so there is no other path. The ledger entry is the
// authoritative record of the change; the audit.event is the product event.
// The actor's membership is share-locked for the whole transaction
// (auth.Load), so an admin removed concurrently either is denied or has every
// change ordered before the removal in the ledger.

func micros(t time.Time) string { return strconv.FormatInt(t.UnixMicro(), 10) }

// POST /v1/grants/{id}/revoke: revoke one asset grant (admins).
func (s *Service) revokeGrant(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var ok bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bb.grants WHERE id = $1 AND asset_id IS NOT NULL AND revoked_at IS NULL)`, id).Scan(&ok); err != nil {
		return err
	}
	if !ok {
		return errNotFound // unknown, foreign, room grant, or already revoked
	}
	if err := audit(ctx, tx, a, "grant.revoke", "grant", id); err != nil {
		return err
	}
	a.track(ledger.GrantRevoke, id, "")
	a.andThen(func(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
		g := Grant{}
		if err := tx.QueryRow(ctx, `SELECT id::text, asset_id::text, membership_id::text, actions, expires_at, revoked_at
			FROM bb.grants WHERE id = $1`, id).Scan(&g.ID, &g.AssetID, &g.MembershipID, &g.Actions, &g.ExpiresAt, &g.RevokedAt); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, g)
		return nil
	})
	return nil
}

// POST /v1/rooms/{id}/guests/{membership}/revoke: revoke every active grant
// the membership holds on the room (admins). Access ends with the commit: all
// room reads require an unrevoked grant. The membership itself stays (it may
// hold other rooms); POST /v1/members/{id}/remove ends it tenant-wide.
func (s *Service) revokeGuest(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	room, err := pathID(r, "id")
	if err != nil {
		return err
	}
	mem, err := pathID(r, "membership")
	if err != nil {
		return err
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id::text FROM bb.grants WHERE room_id = $1 AND membership_id = $2 AND revoked_at IS NULL ORDER BY id`, room, mem)
	if err != nil {
		return err
	}
	grants, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	if len(grants) == 0 {
		return errNotFound
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "room.guest_revoke", "membership", mem); err != nil {
		return err
	}
	for _, g := range grants {
		a.track(ledger.GrantRevoke, g, "")
	}
	a.andThen(func(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
		writeJSON(w, http.StatusOK, map[string]any{"room_id": room, "membership_id": mem, "revoked_grants": grants})
		return nil
	})
	return nil
}

// POST /v1/members/{id}/remove: permanent removal (membership.status =
// removed; DATA-04 makes it irreversible). Admins remove members, auditors and
// guests; only an owner removes an admin; owners and oneself cannot be removed here.
func (s *Service) removeMember(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var role, status string
	err = tx.QueryRow(ctx, `SELECT role, status FROM bb.memberships WHERE id = $1`, id).Scan(&role, &status)
	if errors.Is(err, pgx.ErrNoRows) {
		return errNotFound
	}
	if err != nil {
		return err
	}
	if id == a.MembershipID || role == "owner" || (role == "admin" && a.Role != "owner") {
		return errDenied
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "membership.remove", "membership", id); err != nil {
		return err
	}
	a.track(ledger.MembershipState, id, "removed")
	a.andThen(func(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
		m := Member{}
		if err := tx.QueryRow(ctx, `SELECT id::text, role, coalesce(display_name, ''), status FROM bb.memberships WHERE id = $1`, id).
			Scan(&m.MembershipID, &m.Role, &m.DisplayName, &m.Status); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, m)
		return nil
	})
	return nil
}

// POST /v1/assets/{id}/tombstone | /restore (admins). DATA-04 rules apply:
// tombstoning respects the records-retention floor (CONFLICT), restore is
// possible only from tombstoned (not purging/purged). Tombstoned assets vanish
// at once for members and from every room; admins still see them.
func (s *Service) tombstoneAsset(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	return s.assetLifecycle(ctx, tx, a, r, ledger.AssetTombstone, "asset.tombstone")
}

func (s *Service) restoreAsset(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	return s.assetLifecycle(ctx, tx, a, r, ledger.AssetRestore, "asset.restore")
}

func (s *Service) assetLifecycle(ctx context.Context, tx pgx.Tx, a actor, r *http.Request, kind, action string) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := loadAsset(ctx, tx, a, id); err != nil { // pool asset of this tenant, not purged
		return err
	}
	if err := audit(ctx, tx, a, action, "asset", id); err != nil {
		return err
	}
	a.track(kind, id, "")
	a.andThen(func(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
		as, err := loadAsset(ctx, tx, a, id)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, as)
		return nil
	})
	return nil
}

// retentionFloor is the bb.assets.retain_until for a retention_until date:
// the end of that day, UTC.
func retentionFloor(date string) (time.Time, error) {
	d, err := time.Parse(time.DateOnly, date)
	if err != nil {
		return time.Time{}, err
	}
	return d.AddDate(0, 0, 1), nil
}
