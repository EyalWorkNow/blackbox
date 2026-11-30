package pool

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/csv"
	"encoding/hex"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
)

// Management routes used by the web application (apps/datapool-web). Same
// rules as the rest of the package: tenant only from memberships, admins
// authorize, every tracked change goes through the request transaction's
// Lifecycle.CheckTx/OpTx (ledger receipt), every mutation writes an allow
// audit.event before the change.

// ---- account codes (team membership without a privileged lookup) -----------

// An account code names a subject and proves that the subject itself showed it
// recently: "bbu1.<subject id>.<expiry unix s>.<mac>", MACed with AccountKey,
// valid 24 h, and only GET /v1/me returns it, to that subject. An admin adds a
// member by the code the person gave them; a subject id seen elsewhere (e.g.
// in a deny audit event) is not enough. Limitation: there is no acceptance step
// (the core membership status has no "invited" state); within its lifetime a
// leaked code lets an admin add that person to their own tenant only.
const accountPrefix = "bbu1."

func (s *Service) accountMAC(who, exp string) string {
	m := hmac.New(sha256.New, s.AccountKey)
	m.Write([]byte("bb-account-code-v3\x00" + who + "\x00" + exp))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

// accountCodeTTL: a code shown on GET /v1/me is valid for one day.
const accountCodeTTL = 24 * time.Hour

// accountCode names the person as the IdP does (issuer, subject): membership
// creation binds exactly that identity in the ledger (DATA-06).
func (s *Service) accountCode(issuer, subject string, now time.Time) string {
	if len(s.AccountKey) < 32 || issuer == "" || subject == "" {
		return ""
	}
	who := base64.RawURLEncoding.EncodeToString([]byte(issuer + "\n" + subject))
	exp := strconv.FormatInt(now.Add(accountCodeTTL).Unix(), 10)
	return accountPrefix + who + "." + exp + "." + s.accountMAC(who, exp)
}

// accountSubject returns the identity named by a valid, unexpired code.
func (s *Service) accountSubject(code string, now time.Time) (issuer, subject string, ok bool) {
	if len(s.AccountKey) < 32 || !strings.HasPrefix(code, accountPrefix) || len(code) > 2048 {
		return "", "", false
	}
	parts := strings.Split(strings.TrimPrefix(code, accountPrefix), ".")
	if len(parts) != 3 {
		return "", "", false
	}
	exp, err := strconv.ParseInt(parts[1], 10, 64)
	if err != nil || parts[1] != strconv.FormatInt(exp, 10) || !hmac.Equal([]byte(parts[2]), []byte(s.accountMAC(parts[0], parts[1]))) {
		return "", "", false
	}
	if now.Unix() >= exp || time.Unix(exp, 0).Sub(now) > accountCodeTTL {
		return "", "", false
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", "", false
	}
	issuer, subject, ok = strings.Cut(string(raw), "\n")
	return issuer, subject, ok && issuer != "" && subject != ""
}

// POST /v1/members {account_code, role, display_name}: admins add members and
// auditors; only an owner adds an admin. Nobody adds an owner or a guest
// (guests come only from room invitations). A subject that already has a
// membership here (even a removed one) is CONFLICT: removal is permanent.
func (s *Service) addMember(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	var in struct {
		AccountCode string `json:"account_code"`
		Role        string `json:"role"`
		DisplayName string `json:"display_name"`
	}
	if err := decode(r, &in); err != nil || !validName(in.DisplayName, 200) {
		return errInvalid
	}
	if !slices.Contains([]string{"member", "auditor", "admin"}, in.Role) {
		return errInvalid
	}
	if in.Role == "admin" && a.Role != "owner" {
		return errDenied
	}
	iss, subj, ok := s.accountSubject(strings.TrimSpace(in.AccountCode), time.Now())
	if !ok {
		return errInvalid
	}
	// DATA-06: a membership exists only with a membership.create ledger entry
	// bound to this IdP identity (Lifecycle.CreateMembershipTx); abandoned in
	// the ledger if the request transaction fails (see tenant()).
	if err := requireStepUp(a); err != nil {
		return err
	}
	id, err := s.Life.CreateMembershipTx(ctx, tx, a.TenantID, db.MembershipSpec{Issuer: iss, Subject: subj, Role: in.Role, DisplayName: in.DisplayName})
	if err != nil {
		return err // already a member (or removed): CONFLICT
	}
	a.fx.members = append(a.fx.members, id)
	m := Member{}
	if err := tx.QueryRow(ctx, `SELECT id::text, role, coalesce(display_name, ''), status FROM bb.memberships WHERE id = $1`, id).
		Scan(&m.MembershipID, &m.Role, &m.DisplayName, &m.Status); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "membership.add", "membership", m.MembershipID); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, m)
	return nil
}

// ---- asset lifecycle: legal hold, retention, purge ---------------------------

// POST /v1/assets/{id}/legal-hold: place a legal hold (admins). Releasing a
// hold is the privileged path only (bb.apply_entry refuses it for bb_app).
func (s *Service) holdAsset(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	as, err := loadAsset(ctx, tx, a, id)
	if err != nil {
		return err
	}
	if as.LegalHold {
		return errConflict
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "asset.hold", "asset", id); err != nil {
		return err
	}
	a.track(ledger.AssetHold, id, "on")
	a.andThen(respondAsset(id, http.StatusOK))
	return nil
}

// POST /v1/assets/{id}/retention {retention_until}: extend the records-retention
// floor (admins). Shortening or removing it is the privileged path: CONFLICT.
func (s *Service) extendRetention(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		RetentionUntil string `json:"retention_until"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	floor, err := retentionFloor(in.RetentionUntil)
	if err != nil || floor.After(time.Now().AddDate(100, 0, 0)) {
		return errInvalid
	}
	if _, err := loadAsset(ctx, tx, a, id); err != nil {
		return err
	}
	var cur *time.Time
	if err := tx.QueryRow(ctx, `SELECT retain_until FROM bb.assets WHERE id = $1`, id).Scan(&cur); err != nil {
		return err
	}
	if cur != nil && !floor.After(*cur) {
		return errConflict
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "asset.retention", "asset", id); err != nil {
		return err
	}
	a.track(ledger.AssetRetention, id, micros(floor))
	a.andThen(respondAsset(id, http.StatusOK))
	return nil
}

// POST /v1/assets/{id}/purge: start the irreversible destruction of a
// tombstoned asset (admins). bb.apply_entry refuses (CONFLICT) while the asset
// is not tombstoned, is under legal hold, or before purge_after / the
// retention floor.
func (s *Service) purgeAsset(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := loadAsset(ctx, tx, a, id); err != nil {
		return err
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "asset.purge", "asset", id); err != nil {
		return err
	}
	a.track(ledger.AssetPurge, id, "")
	a.andThen(func(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
		var lc string
		if err := tx.QueryRow(ctx, `SELECT lifecycle FROM bb.assets WHERE id = $1`, id).Scan(&lc); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"id": id, "lifecycle": lc})
		return nil
	})
	return nil
}

func respondAsset(id string, status int) tenantHandler {
	return func(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
		as, err := loadAsset(ctx, tx, a, id)
		if err != nil {
			return err
		}
		writeJSON(w, status, as)
		return nil
	}
}

// ---- reads for the management screens (admins) -------------------------------

// GET /v1/assets/{id}/grants: the asset's ledgered grants (active, expired and revoked).
func (s *Service) listAssetGrants(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := loadAsset(ctx, tx, a, id); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, asset_id::text, membership_id::text, actions, expires_at, revoked_at
		FROM bb.grants WHERE asset_id = $1 AND created_seq IS NOT NULL ORDER BY id LIMIT 500`, id)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Grant])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

type RoomGuest struct {
	MembershipID string     `json:"membership_id"`
	DisplayName  string     `json:"display_name"`
	Role         string     `json:"role"`
	Status       string     `json:"status"`
	GrantID      string     `json:"grant_id"`
	ExpiresAt    *time.Time `json:"expires_at"`
	Expired      bool       `json:"expired"`
}

// GET /v1/rooms/{id}/guests: unrevoked, ledgered room grants and their holders.
func (s *Service) listRoomGuests(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	room, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT m.id::text, coalesce(m.display_name, ''), m.role, m.status, g.id::text, g.expires_at,
		  (g.expires_at IS NOT NULL AND g.expires_at <= now())
		FROM bb.grants g JOIN bb.memberships m ON m.tenant_id = g.tenant_id AND m.id = g.membership_id
		WHERE g.room_id = $1 AND g.created_seq IS NOT NULL AND g.revoked_at IS NULL ORDER BY m.display_name, g.id LIMIT 500`, room)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[RoomGuest])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// POST /v1/rooms/{id}/guests/{membership}/expiry {expires_at}: make the
// membership's room access end at expires_at (admins). Each unrevoked room
// grant is shortened through the ledger (grant.expiry); lengthening an
// existing expiry is the privileged path: CONFLICT.
func (s *Service) expireGuest(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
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
	var in struct {
		ExpiresAt time.Time `json:"expires_at"`
	}
	if err := decode(r, &in); err != nil || !in.ExpiresAt.After(time.Now()) || in.ExpiresAt.After(time.Now().AddDate(1, 0, 0)) {
		return errInvalid
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
		return err
	}
	type g struct {
		ID  string
		Exp *time.Time
	}
	rows, err := tx.Query(ctx, `SELECT id::text, expires_at FROM bb.grants WHERE room_id = $1 AND membership_id = $2
		AND created_seq IS NOT NULL AND revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now()) ORDER BY id`, room, mem)
	if err != nil {
		return err
	}
	grants, err := pgx.CollectRows(rows, pgx.RowToStructByPos[g])
	if err != nil {
		return err
	}
	if len(grants) == 0 {
		return errNotFound
	}
	for _, x := range grants {
		if x.Exp != nil && in.ExpiresAt.After(*x.Exp) {
			return errConflict
		}
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "room.guest_expiry", "membership", mem); err != nil {
		return err
	}
	for _, x := range grants {
		a.track(ledger.GrantExpiry, x.ID, micros(in.ExpiresAt))
	}
	a.andThen(func(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
		var exp time.Time
		if err := tx.QueryRow(ctx, `SELECT max(expires_at) FROM bb.grants WHERE room_id = $1 AND membership_id = $2 AND revoked_at IS NULL`, room, mem).Scan(&exp); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"room_id": room, "membership_id": mem, "expires_at": exp})
		return nil
	})
	return nil
}

type InvitationInfo struct {
	ID        string    `json:"id"`
	Email     string    `json:"email"`
	ExpiresAt time.Time `json:"expires_at"`
	Status    string    `json:"status"`
}

// GET /v1/rooms/{id}/invitations: the room's invitations and their state
// (pending, redeemed, revoked, expired). Never the token: only its hash exists.
func (s *Service) listInvitations(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	room, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT i.id::text, i.invited_email, i.expires_at, CASE
		  WHEN i.redeemed_at IS NOT NULL THEN 'redeemed'
		  WHEN EXISTS (SELECT 1 FROM pool.invitation_revocations v WHERE v.invitation_id = i.id) THEN 'revoked'
		  WHEN i.expires_at <= now() THEN 'expired' ELSE 'pending' END
		FROM bb.invitations i WHERE i.room_id = $1 ORDER BY i.expires_at DESC, i.id LIMIT 500`, room)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[InvitationInfo])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// ---- audit history and export ------------------------------------------------

// GET /v1/audit/events?format=json|csv&limit=: the tenant's audit events,
// newest first (owner/admin/auditor). The payloads are the contract-valid
// audit.event objects written in each request's transaction; they hold ids and
// codes only. ponytail: no pagination beyond limit (max 5000).
func (s *Service) listAudit(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if !a.IsAdmin() && a.Role != "auditor" {
		return errDenied
	}
	q := r.URL.Query()
	limit := 200
	if v := q.Get("limit"); v != "" {
		n, err := pageLimitN(v, 5000)
		if err != nil {
			return err
		}
		limit = n
	}
	format := q.Get("format")
	if format != "" && format != "json" && format != "csv" {
		return errInvalid
	}
	rows, err := tx.Query(ctx, `SELECT payload FROM bb.outbox WHERE kind = 'audit.event' ORDER BY created_at DESC, id DESC LIMIT $1`, limit)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowTo[map[string]any])
	if err != nil {
		return err
	}
	if format != "csv" {
		writeJSON(w, http.StatusOK, map[string]any{"items": items})
		return nil
	}
	w.Header().Set("Content-Type", "text/csv; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="audit-events.csv"`)
	w.WriteHeader(http.StatusOK)
	cw := csv.NewWriter(w)
	_ = cw.Write(auditCSVHeader)
	for _, ev := range items {
		_ = cw.Write(auditCSVRow(ev))
	}
	cw.Flush()
	return cw.Error()
}

var auditCSVHeader = []string{"occurred_at", "event_id", "action", "decision", "reason_code", "actor_type", "actor_id", "target_type", "target_id", "correlation_id"}

// auditCSVRow flattens one event. Every field is pattern-bounded by the audit
// contract (ids, codes, timestamps); a value starting with a spreadsheet
// formula character is still prefixed with ' so a CSV viewer never evaluates it.
func auditCSVRow(ev map[string]any) []string {
	str := func(v any) string { s, _ := v.(string); return s }
	sub := func(k, f string) string { m, _ := ev[k].(map[string]any); return str(m[f]) }
	row := []string{str(ev["occurred_at"]), str(ev["event_id"]), str(ev["action"]), str(ev["decision"]), str(ev["reason_code"]),
		sub("actor", "type"), sub("actor", "id"), sub("target", "type"), sub("target", "id"), str(ev["correlation_id"])}
	for i, v := range row {
		if v != "" && strings.ContainsRune("=+-@\t\r", rune(v[0])) {
			row[i] = "'" + v
		}
	}
	return row
}

func pageLimitN(v string, max int) (int, error) {
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > max {
		return 0, errInvalid
	}
	return n, nil
}
