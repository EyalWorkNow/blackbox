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
	in.Email = strings.ToLower(strings.TrimSpace(in.Email))
	if len(in.Email) > 320 || !emailRe.MatchString(in.Email) || in.ExpiresInHours < 1 || in.ExpiresInHours > 720 {
		return errInvalid
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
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
func (s *Service) redeemInvitation(w http.ResponseWriter, r *http.Request) {
	p, sub, ok := s.authenticate(w, r)
	if !ok {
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
	h := sha256.Sum256([]byte(in.Token))
	var status, tenant, room, mem *string
	err := pgx.BeginFunc(r.Context(), s.DB, func(tx pgx.Tx) error {
		return tx.QueryRow(r.Context(), `SELECT r_status, r_tenant::text, r_room::text, r_membership::text
			FROM pool.redeem_invitation($1, $2, $3, $4, $5, $6)`,
			h[:], sub, p.Email, p.EmailVerified, in.AcceptNDA, corrID(w)).Scan(&status, &tenant, &room, &mem)
	})
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		// unknown, expired, used, revoked membership, or another identity: indistinguishable
		apierr.Write(w, apierr.NotFound, corrID(w))
	case err != nil:
		s.writeErr(w, r, err)
	case *status == "nda_required":
		writeJSON(w, http.StatusOK, map[string]any{"status": "nda_required"})
	default:
		writeJSON(w, http.StatusOK, map[string]any{"status": "redeemed", "tenant_id": tenant, "room_id": room, "membership_id": mem})
	}
}
