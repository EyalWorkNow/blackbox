package pool

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/apierr"
	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
)

// ROOM-02. An invitation is a 256-bit random token bound to (tenant, room,
// invited email, expiry), stored only as SHA-256, redeemable once, and only by
// an authenticated subject whose IdP-VERIFIED email equals the invited one.
// Holding the link is therefore never enough: a forwarded link redeemed by
// anyone else fails exactly like an unknown token and is not consumed.

const tokenPrefix = "bbi1_"

var (
	emailRe = regexp.MustCompile(`^[^\s@<>()\[\],;:"]{1,64}@[a-z0-9.-]{1,253}\.[a-z]{2,63}$`)
	tokenRe = regexp.MustCompile(`^` + tokenPrefix + `[A-Za-z0-9_-]{43}$`)
)

type Invitation struct {
	ID        string    `json:"id"`
	RoomID    string    `json:"room_id"`
	Email     string    `json:"email"`
	ExpiresAt time.Time `json:"expires_at"`
	Token     string    `json:"token"` // shown once, never stored
}

// canonicalEmail is the one form in which invited addresses are stored and
// asserted (migration 0103 compares them exactly): trimmed, ASCII A-Z lowered,
// every other byte unchanged. Independent of database locale and of Unicode
// case folding.
func canonicalEmail(e string) string {
	b := []byte(strings.TrimSpace(e))
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

func newToken() (string, []byte) {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error (Go 1.24+)
	t := tokenPrefix + base64.RawURLEncoding.EncodeToString(b)
	h := sha256.Sum256([]byte(t))
	return t, h[:]
}

func (s *Service) createInvitation(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	room, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Email          string `json:"email"`
		ExpiresInHours int    `json:"expires_in_hours"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	in.Email = canonicalEmail(in.Email)
	if len(in.Email) > 320 || !emailRe.MatchString(in.Email) || in.ExpiresInHours < 1 || in.ExpiresInHours > 720 {
		return errInvalid
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
		return err
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	tok, hash := newToken()
	inv := Invitation{RoomID: room, Email: in.Email, Token: tok}
	err = tx.QueryRow(ctx, `INSERT INTO bb.invitations(tenant_id, room_id, invited_email, token_sha256, expires_at)
		VALUES ((SELECT bb.current_tenant()), $1, $2, $3, now() + make_interval(hours => $4))
		RETURNING id::text, expires_at`, room, in.Email, hash, in.ExpiresInHours).Scan(&inv.ID, &inv.ExpiresAt)
	if err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "invitation.create", "invitation", inv.ID); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, inv)
	return nil
}

// POST /v1/invitations/redeem: authenticated, but no tenant yet. The tenant is
// derived inside pool.redeem_invitation from the server-side token index.
// Order: rate limits (subject, address) -> body -> redemption with the step-up
// result -> answer. A caller without step-up always gets the RFC 9470
// challenge, whatever the token, so the challenge is no oracle; the function
// still records a deny event (STEP_UP_REQUIRED) when the token is known.
func (s *Service) redeemInvitation(w http.ResponseWriter, r *http.Request) {
	p, sub, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	if s.limited(w, r, "redeem|sub|"+sub, s.RedeemPerSubject, true) || s.limited(w, r, "redeem|addr|"+s.clientAddr(r), s.RedeemPerAddr, true) {
		return
	}
	var in struct {
		Token     string `json:"token"`
		AcceptNDA bool   `json:"accept_nda"`
	}
	if err := decode(r, &in); err != nil || !tokenRe.MatchString(in.Token) {
		apierr.Write(w, apierr.InvalidRequest, corrID(w))
		return
	}
	strong := s.StepUp.Satisfied(p, time.Now())
	h := sha256.Sum256([]byte(in.Token))
	var status, tenant, room, mem *string
	refused, newMem := false, false
	grant, xid := "", ""
	// A refusal is zero rows, not an error: the transaction must COMMIT so the
	// deny event the function wrote into the inviting tenant is kept.
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		// The identity reaches the function only as a signed assertion bound to
		// this transaction (R1): a caller cannot pass another subject or flags.
		if err := s.Scoper.BindPrincipal(r.Context(), tx, db.Principal{SubjectID: sub, Email: canonicalEmail(p.Email),
			EmailVerified: p.EmailVerified, StepUp: strong}); err != nil {
			return err
		}
		err := tx.QueryRow(r.Context(), `SELECT r_status, r_tenant::text, r_room::text, r_membership::text
			FROM pool.redeem_invitation($1, $2, $3)`, h[:], in.AcceptNDA, corrID(w)).Scan(&status, &tenant, &room, &mem)
		if errors.Is(err, pgx.ErrNoRows) {
			refused = true
			return nil
		}
		if err != nil || *status != "ok" {
			return err
		}
		// DATA-05/06: a guest membership the function created needs a
		// membership.create entry bound to the authenticated person, and the
		// room grant a grant.create entry. Same transaction, scoped to the
		// tenant the function derived from the token; nothing fallible follows but COMMIT.
		if err := s.Scoper.BindTenant(r.Context(), tx, *tenant); err != nil {
			return err
		}
		// captured before anything is appended: settles a failed or lost COMMIT
		if err := tx.QueryRow(r.Context(), `SELECT pg_catalog.pg_current_xact_id()::text`).Scan(&xid); err != nil {
			return err
		}
		if newMem, err = s.Life.LedgerStagedMembershipTx(r.Context(), tx, *tenant, *mem, p.Issuer, p.Subject, "guest"); err != nil {
			return err
		}
		grant, err = s.Life.CreateGrantTx(r.Context(), tx, *tenant, db.GrantSpec{Room: *room, Membership: *mem, Actions: []string{"metadata", "view"}})
		return err
	})
	// Something was appended (a new guest membership and/or the room grant):
	// ask the database what the transaction became before abandoning. A
	// COMMIT whose reply was lost is a successful redemption; abandoning it
	// would lock the guest out for good (review R2 finding 3).
	if err != nil && (newMem || grant != "") {
		var ms, gs []string
		if newMem {
			ms = []string{*mem}
		}
		if grant != "" {
			gs = []string{grant}
		}
		if serr := s.Life.SettleLost(r.Context(), *tenant, xid, ms, gs, err); serr != nil {
			s.Log.Error("redemption failed after ledger appends", "correlation_id", corrID(w), "err", serr)
			err = serr
		} else {
			err = nil // committed: the redemption succeeded, only the reply was lost
		}
	}
	switch {
	case err != nil:
		s.writeErr(w, r, err)
	case !strong:
		s.Log.Info("redemption needs step-up", "correlation_id", corrID(w), "subject", sub)
		w.Header().Set("WWW-Authenticate", s.challenge(s.StepUp))
		apierr.Write(w, apierr.AuthRequired, corrID(w))
	case refused:
		// unknown, expired, used, revoked, closed room, inactive membership, or another identity: indistinguishable
		apierr.Write(w, apierr.NotFound, corrID(w))
	case *status == "nda_required":
		writeJSON(w, http.StatusOK, map[string]any{"status": "nda_required"})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"status": "redeemed", "tenant_id": tenant, "room_id": room, "membership_id": mem})
	}
}

// POST /v1/invitations/{id}/revoke (admins of the room's tenant): an unredeemed
// invitation can no longer be redeemed (pool.redeem_invitation refuses it with
// INVITATION_REVOKED). A redeemed one is CONFLICT: revoke the guest instead.
func (s *Service) revokeInvitation(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var room string
	var redeemed bool
	err = tx.QueryRow(ctx, `SELECT room_id::text, redeemed_at IS NOT NULL FROM bb.invitations WHERE id = $1 FOR UPDATE`, id).Scan(&room, &redeemed)
	if err != nil {
		return err // pgx.ErrNoRows: unknown or foreign -> NOT_FOUND
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
		return err
	}
	if redeemed {
		return errConflict
	}
	var at time.Time
	err = tx.QueryRow(ctx, `INSERT INTO pool.invitation_revocations(tenant_id, invitation_id, revoked_by)
		VALUES ((SELECT bb.current_tenant()), $1, $2) ON CONFLICT DO NOTHING RETURNING revoked_at`, id, a.MembershipID).Scan(&at)
	if errors.Is(err, pgx.ErrNoRows) {
		return errConflict // already revoked
	}
	if err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "invitation.revoke", "invitation", id); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "room_id": room, "revoked_at": at})
	return nil
}
