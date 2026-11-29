// Package pool is the Startup Data Pool + investor data room HTTP API
// (POOL-01 catalog, ROOM-01 rooms, ROOM-02 invitations, ROOM-04 Q&A).
//
// Every request: bearer access token validated (auth.Verifier) -> subject ->
// tenant chosen ONLY among the subject's memberships (header X-BB-Tenant may
// select one, never add one) -> one tenant-scoped transaction (db.Scoper) in
// which the active membership is re-read and the handler runs, so the
// authorization decision, the change and its audit event commit together.
// Inaccessible or foreign resources are NOT_FOUND (no enumeration).
package pool

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/EyalWorkNow/blackbox/services/control/internal/apierr"
	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
)

// TokenVerifier is satisfied by *auth.Verifier.
type TokenVerifier interface {
	Verify(ctx context.Context, raw string) (auth.Principal, error)
}

type Service struct {
	DB        *pgxpool.Pool // runtime role (bb_app) pool from db.NewPool
	Scoper    db.Scoper
	Verifier  TokenVerifier
	CursorKey []byte // >= 32 bytes; signs tenant-bound pagination cursors
	Log       *slog.Logger
}

// TenantHeader selects one of the caller's memberships. It is never authority.
const TenantHeader = "X-BB-Tenant"

func (s *Service) resolver() auth.Resolver { return auth.Resolver{Pool: s.DB, Scoper: s.Scoper} }

// Register adds every route of this package to mux.
func (s *Service) Register(mux *http.ServeMux) {
	h := func(pattern string, fn http.HandlerFunc) { mux.HandleFunc(pattern, fn) }
	h("GET /v1/me", s.getMe)
	h("GET /v1/workspaces", s.tenant(s.listWorkspaces))
	h("GET /v1/members", s.tenant(s.listMembers))
	h("POST /v1/datasets", s.tenant(s.createDataset))
	h("GET /v1/datasets", s.tenant(s.listDatasets))
	h("GET /v1/datasets/{id}", s.tenant(s.getDataset))
	h("POST /v1/datasets/{id}/folders", s.tenant(s.createFolder))
	h("GET /v1/datasets/{id}/folders", s.tenant(s.listFolders))
	h("POST /v1/assets", s.tenant(s.createAsset))
	h("GET /v1/assets", s.tenant(s.listAssets))
	h("GET /v1/assets/{id}", s.tenant(s.getAsset))
	h("POST /v1/assets/{id}/grants", s.tenant(s.createGrant))
	h("POST /v1/grants/{id}/revoke", s.tenant(s.revokeGrant))
	h("POST /v1/rooms", s.tenant(s.createRoom))
	h("GET /v1/rooms", s.tenant(s.listRooms))
	h("GET /v1/rooms/{id}", s.tenant(s.getRoom))
	h("GET /v1/rooms/{id}/documents", s.tenant(s.listRoomDocuments))
	h("POST /v1/rooms/{id}/documents", s.tenant(s.addRoomDocument))
	h("POST /v1/rooms/{id}/documents/{asset}/remove", s.tenant(s.removeRoomDocument))
	h("POST /v1/rooms/{id}/publish", s.tenant(s.publishRoom))
	h("POST /v1/rooms/{id}/invitations", s.tenant(s.createInvitation))
	h("POST /v1/invitations/redeem", s.redeemInvitation)
	h("POST /v1/rooms/{id}/questions", s.tenant(s.askQuestion))
	h("GET /v1/rooms/{id}/questions", s.tenant(s.listQuestions))
	h("POST /v1/questions/{id}/answers", s.tenant(s.answerQuestion))
	h("POST /v1/answers/{id}/approve", s.tenant(s.approveAnswer))
}

// ---- errors ---------------------------------------------------------------

type apiError struct{ code apierr.Code }

func (e apiError) Error() string { return string(e.code) }

func fail(c apierr.Code) error { return apiError{c} }

var (
	errNotFound = fail(apierr.NotFound)
	errDenied   = fail(apierr.AccessDenied)
	errInvalid  = fail(apierr.InvalidRequest)
	errConflict = fail(apierr.Conflict)
)

func corrID(w http.ResponseWriter) string {
	if id := w.Header().Get("X-Correlation-ID"); len(id) == 32 {
		return id
	}
	return strings.Repeat("0", 32)
}

// writeErr maps any error to the standard, fixed-message error shape.
func (s *Service) writeErr(w http.ResponseWriter, r *http.Request, err error) {
	var ae apiError
	var pe *pgconn.PgError
	code := apierr.Internal
	switch {
	case errors.As(err, &ae):
		code = ae.code
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, db.ErrNotFound):
		code = apierr.NotFound
	case errors.Is(err, db.ErrConflict):
		code = apierr.Conflict
	case errors.As(err, &pe):
		switch pe.Code {
		case "23503": // reference to a row that is not in this tenant (RLS) or does not exist
			code = apierr.NotFound
		case "23505", "BB409", "40001":
			code = apierr.Conflict
		case "23514", "22P02", "22001", "22007", "22008":
			code = apierr.InvalidRequest
		}
	}
	if code == apierr.Internal {
		s.Log.Error("request failed", "correlation_id", corrID(w), "route", r.Pattern, "err", err)
	}
	apierr.Write(w, code, corrID(w))
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// decode reads exactly one JSON object (<= 64 KiB, no unknown fields).
func decode(r *http.Request, dst any) error {
	if ct := r.Header.Get("Content-Type"); ct != "application/json" && !strings.HasPrefix(ct, "application/json;") {
		return errInvalid
	}
	d := json.NewDecoder(io.LimitReader(r.Body, 64<<10))
	d.DisallowUnknownFields()
	if err := d.Decode(dst); err != nil {
		return errInvalid
	}
	if _, err := d.Token(); err != io.EOF {
		return errInvalid
	}
	return nil
}

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// pathID returns a canonical UUID path value or NOT_FOUND.
func pathID(r *http.Request, name string) (string, error) {
	v := r.PathValue(name)
	if !uuidRe.MatchString(v) {
		return "", errNotFound
	}
	return v, nil
}

func validUUID(v string) bool { return uuidRe.MatchString(v) }

// ---- authentication and tenant selection -----------------------------------

type actor struct {
	auth.Membership
	SubjectID string
	Corr      string
}

func (a actor) catalogUser() bool { return a.IsAdmin() || a.Role == "member" }

func (a actor) auditType() string {
	if a.Role == "guest" {
		return "guest"
	}
	return "user"
}

func (s *Service) authenticate(w http.ResponseWriter, r *http.Request) (auth.Principal, string, bool) {
	p, err := s.Verifier.Verify(r.Context(), auth.BearerToken(r))
	if err != nil {
		apierr.Write(w, apierr.AuthRequired, corrID(w))
		return p, "", false
	}
	sub, err := s.resolver().SubjectID(r.Context(), p)
	if err != nil {
		s.writeErr(w, r, err)
		return p, "", false
	}
	return p, sub, true
}

type tenantHandler func(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error

// tenant wraps a handler: authenticate, select the tenant among the subject's
// memberships, then run the handler inside ONE scoped transaction after
// re-reading the active membership there.
func (s *Service) tenant(fn tenantHandler) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_, sub, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		ctx := r.Context()
		cands, err := s.resolver().CandidateTenants(ctx, sub)
		if err != nil {
			s.writeErr(w, r, err)
			return
		}
		var tid string
		switch sel := r.Header.Get(TenantHeader); {
		case sel != "":
			if !slices.Contains(cands, sel) {
				apierr.Write(w, apierr.NotFound, corrID(w))
				return
			}
			tid = sel
		case len(cands) == 1:
			tid = cands[0]
		case len(cands) == 0:
			apierr.Write(w, apierr.AccessDenied, corrID(w))
			return
		default: // several memberships: the client must choose (SHARED-CONTRACTS 2)
			apierr.Write(w, apierr.InvalidRequest, corrID(w))
			return
		}
		var resp *buffered
		err = s.Scoper.InTenant(ctx, s.DB, tid, func(tx pgx.Tx) error {
			m, err := auth.Load(ctx, tx, tid, sub)
			if errors.Is(err, auth.ErrNoMembership) {
				return errDenied
			}
			if err != nil {
				return err
			}
			resp = &buffered{h: http.Header{}}
			return fn(ctx, tx, actor{Membership: m, SubjectID: sub, Corr: corrID(w)}, resp, r)
		})
		if err != nil {
			s.writeErr(w, r, err)
			return
		}
		resp.flush(w) // only after COMMIT: a failed commit never leaks a success body
	}
}

// buffered holds the response until the transaction has committed.
type buffered struct {
	h      http.Header
	status int
	body   []byte
}

func (b *buffered) Header() http.Header { return b.h }
func (b *buffered) WriteHeader(s int)   { b.status = s }
func (b *buffered) Write(p []byte) (int, error) {
	b.body = append(b.body, p...)
	return len(p), nil
}
func (b *buffered) flush(w http.ResponseWriter) {
	for k, v := range b.h {
		w.Header()[k] = v
	}
	if b.status == 0 {
		b.status = http.StatusOK
	}
	w.WriteHeader(b.status)
	_, _ = w.Write(b.body)
}

func (s *Service) getMe(w http.ResponseWriter, r *http.Request) {
	_, sub, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	ms, err := s.resolver().Memberships(r.Context(), sub)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"memberships": ms})
}

// ---- audit ------------------------------------------------------------------

// audit writes an audit.event (contract v1) to bb.outbox in the caller's transaction.
func audit(ctx context.Context, tx pgx.Tx, a actor, action, targetType, targetID string) error {
	var eventID string
	if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&eventID); err != nil {
		return err
	}
	return db.Enqueue(ctx, tx, "audit.event", eventID, map[string]any{
		"event_id":       eventID,
		"schema_version": 1,
		"occurred_at":    time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
		"tenant_id":      a.TenantID,
		"actor":          map[string]string{"type": a.auditType(), "id": a.MembershipID},
		"action":         action,
		"target":         map[string]string{"type": targetType, "id": targetID},
		"decision":       "allow",
		"correlation_id": a.Corr,
	})
}

// ---- cursors -----------------------------------------------------------------

// cursor = "<after-id>.<mac>", mac over tenant, membership, list kind and after-id:
// a cursor is useless in another tenant, for another user or another list.
func (s *Service) cursorMAC(a actor, kind, after string) string {
	m := hmac.New(sha256.New, s.CursorKey)
	m.Write([]byte("bb-cursor-v1\x00" + a.TenantID + "\x00" + a.MembershipID + "\x00" + kind + "\x00" + after))
	return hex.EncodeToString(m.Sum(nil)[:16])
}

func (s *Service) makeCursor(a actor, kind, after string) string {
	return after + "." + s.cursorMAC(a, kind, after)
}

// parseCursor returns the after-id ("" for none) or INVALID_REQUEST.
func (s *Service) parseCursor(a actor, kind, c string) (string, error) {
	if c == "" {
		return "", nil
	}
	after, mac, ok := strings.Cut(c, ".")
	if !ok || !validUUID(after) || !hmac.Equal([]byte(mac), []byte(s.cursorMAC(a, kind, after))) {
		return "", errInvalid
	}
	return after, nil
}

func pageLimit(r *http.Request) (int, error) {
	v := r.URL.Query().Get("limit")
	if v == "" {
		return 50, nil
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 200 {
		return 0, errInvalid
	}
	return n, nil
}
