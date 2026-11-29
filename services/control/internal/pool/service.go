// Package pool is the Startup Data Pool + investor data room HTTP API
// (POOL-01 catalog, ROOM-01 rooms, ROOM-02 invitations, ROOM-04 Q&A).
//
// Every request: bearer access token validated (auth.Verifier) -> subject ->
// tenant chosen ONLY among the subject's memberships (header X-BB-Tenant may
// select one, never add one) -> one tenant-scoped transaction (db.Scoper) in
// which the active membership is re-read and the handler runs, so the
// authorization decision, the change and its audit event commit together.
// Inaccessible or foreign resources are NOT_FOUND (no enumeration).
//
// Tracked changes (grant revocation, membership removal, asset tombstone/
// restore, retention) are NOT written in that transaction: the handler only
// authorizes and queues them (actor.track), and they run afterwards through
// db.Lifecycle (ledger receipt + bb.apply_entry), which is the only path the
// database accepts. Every request fails closed with DEPENDENCY_UNAVAILABLE
// while the authorization state is not reconciled with the revocation ledger.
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
	"sync"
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
	CursorKey []byte       // >= 32 bytes; signs tenant-bound pagination cursors
	Life      db.Lifecycle // bb_app pool + ledger writer: the only path for tracked changes
	StepUp    auth.StepUp  // required for invitation redemption (must be Valid)
	Log       *slog.Logger

	// Zero values mean the Default* limits.
	RedeemPerSubject, RedeemPerAddr, AuthFailPerAddr Limit

	once sync.Once
	lim  *limiter
}

func (s *Service) limits() *limiter {
	s.once.Do(func() {
		s.lim = newLimiter()
		for _, l := range []struct {
			dst *Limit
			def Limit
		}{{&s.RedeemPerSubject, DefaultRedeemPerSubject}, {&s.RedeemPerAddr, DefaultRedeemPerAddr}, {&s.AuthFailPerAddr, DefaultAuthFailPerAddr}} {
			if *l.dst == (Limit{}) {
				*l.dst = l.def
			}
		}
	})
	return s.lim
}

// TenantHeader selects one of the caller's memberships. It is never authority.
const TenantHeader = "X-BB-Tenant"

func (s *Service) resolver() auth.Resolver { return auth.Resolver{Pool: s.DB, Scoper: s.Scoper} }

// route: a read (no audit of denials) or a mutation whose denials
// (ACCESS_DENIED, NOT_FOUND) are audited as action on target (type, path param;
// param "" = the tenant).
type route struct {
	pattern string
	fn      tenantHandler
	action  string
	target  string
	param   string
}

// Register adds every route of this package to mux.
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/me", s.getMe)
	mux.HandleFunc("POST /v1/invitations/redeem", s.redeemInvitation)
	for _, rt := range []route{
		{"GET /v1/workspaces", s.listWorkspaces, "", "", ""},
		{"GET /v1/members", s.listMembers, "", "", ""},
		{"POST /v1/members/{id}/remove", s.removeMember, "membership.remove", "membership", "id"},
		{"POST /v1/datasets", s.createDataset, "dataset.create", "tenant", ""},
		{"GET /v1/datasets", s.listDatasets, "", "", ""},
		{"GET /v1/datasets/{id}", s.getDataset, "", "", ""},
		{"POST /v1/datasets/{id}/folders", s.createFolder, "folder.create", "tenant", ""},
		{"GET /v1/datasets/{id}/folders", s.listFolders, "", "", ""},
		{"POST /v1/assets", s.createAsset, "asset.create", "tenant", ""},
		{"GET /v1/assets", s.listAssets, "", "", ""},
		{"GET /v1/assets/{id}", s.getAsset, "", "", ""},
		{"POST /v1/assets/{id}/tombstone", s.tombstoneAsset, "asset.tombstone", "asset", "id"},
		{"POST /v1/assets/{id}/restore", s.restoreAsset, "asset.restore", "asset", "id"},
		{"POST /v1/assets/{id}/grants", s.createGrant, "grant.create", "asset", "id"},
		{"POST /v1/grants/{id}/revoke", s.revokeGrant, "grant.revoke", "grant", "id"},
		{"POST /v1/rooms", s.createRoom, "room.create", "tenant", ""},
		{"GET /v1/rooms", s.listRooms, "", "", ""},
		{"GET /v1/rooms/{id}", s.getRoom, "", "", ""},
		{"GET /v1/rooms/{id}/documents", s.listRoomDocuments, "", "", ""},
		{"POST /v1/rooms/{id}/documents", s.addRoomDocument, "room.document_add", "room", "id"},
		{"POST /v1/rooms/{id}/documents/{asset}/remove", s.removeRoomDocument, "room.document_remove", "room", "id"},
		{"POST /v1/rooms/{id}/publish", s.publishRoom, "room.publish", "room", "id"},
		{"POST /v1/rooms/{id}/invitations", s.createInvitation, "invitation.create", "room", "id"},
		{"POST /v1/rooms/{id}/guests/{membership}/revoke", s.revokeGuest, "room.guest_revoke", "membership", "membership"},
		{"POST /v1/rooms/{id}/questions", s.askQuestion, "question.create", "room", "id"},
		{"GET /v1/rooms/{id}/questions", s.listQuestions, "", "", ""},
		{"POST /v1/questions/{id}/answers", s.answerQuestion, "answer.create", "tenant", ""},
		{"POST /v1/answers/{id}/approve", s.approveAnswer, "answer.approve", "tenant", ""},
	} {
		mux.HandleFunc(rt.pattern, s.tenant(rt))
	}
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
	code := errCode(err)
	if code == apierr.Internal {
		s.Log.Error("request failed", "correlation_id", corrID(w), "route", r.Pattern, "err", err)
	}
	apierr.Write(w, code, corrID(w))
}

func errCode(err error) apierr.Code {
	var ae apiError
	var pe *pgconn.PgError
	switch {
	case errors.As(err, &ae):
		return ae.code
	case errors.Is(err, pgx.ErrNoRows), errors.Is(err, db.ErrNotFound):
		return apierr.NotFound
	case errors.Is(err, db.ErrConflict), errors.Is(err, db.ErrLegalHold), errors.Is(err, db.ErrRetained), errors.Is(err, db.ErrWrongState):
		return apierr.Conflict
	case errors.Is(err, db.ErrAuthzPending), errors.Is(err, db.ErrOutcomeUnknown):
		// fail closed / recorded in the ledger but not confirmed: the client re-reads
		return apierr.DependencyUnavailable
	case errors.As(err, &pe):
		switch pe.Code {
		case "23503": // reference to a row that is not in this tenant (RLS) or does not exist
			return apierr.NotFound
		case "23505", "BB409", "40001":
			return apierr.Conflict
		case "23514", "22P02", "22001", "22007", "22008":
			return apierr.InvalidRequest
		case "BB503":
			return apierr.DependencyUnavailable
		}
	}
	return apierr.Internal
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
	fx        *effects
}

// effects are what a handler asks to happen AFTER its transaction committed:
// tracked changes through db.Lifecycle, then (optionally) a second scoped
// transaction that writes the audit event and the response.
type effects struct {
	ops  []trackedOp
	then tenantHandler
}

type trackedOp struct{ kind, target, detail string }

// track queues a ledgered change; then runs after all of them succeeded.
func (a actor) track(kind, target, detail string) {
	a.fx.ops = append(a.fx.ops, trackedOp{kind, target, detail})
}
func (a actor) andThen(fn tenantHandler) { a.fx.then = fn }

func (a actor) catalogUser() bool { return a.IsAdmin() || a.Role == "member" }

func (a actor) auditType() string {
	if a.Role == "guest" {
		return "guest"
	}
	return "user"
}

// authenticate verifies the bearer token. Failures are rate limited per client
// address: once the bucket is empty the token is not even verified.
func (s *Service) authenticate(w http.ResponseWriter, r *http.Request) (auth.Principal, string, bool) {
	key := "authfail:" + clientAddr(r)
	if blocked, wait := s.limits().blocked(key, s.AuthFailPerAddr); blocked {
		s.Log.Warn("authentication rate limited", "correlation_id", corrID(w), "addr", clientAddr(r))
		retryAfter(w, wait)
		apierr.Write(w, apierr.QuotaExceeded, corrID(w))
		return auth.Principal{}, "", false
	}
	p, err := s.Verifier.Verify(r.Context(), auth.BearerToken(r))
	if err != nil {
		s.limits().take(key, s.AuthFailPerAddr)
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
// checking the authorization state and re-reading the active membership there.
// Queued tracked changes run after COMMIT through db.Lifecycle, followed by
// the handler's continuation in a fresh scoped transaction. Denials of
// mutations are audited (decision deny) in their own transaction, because the
// handler's transaction is rolled back.
func (s *Service) tenant(rt route) http.HandlerFunc {
	fn := rt.fn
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
		var who *actor
		fx := &effects{}
		run := func(fn tenantHandler) error {
			return s.Scoper.InTenant(ctx, s.DB, tid, func(tx pgx.Tx) error {
				var ready bool
				if err := tx.QueryRow(ctx, `SELECT pool.authz_ready()`).Scan(&ready); err != nil {
					return err
				}
				if !ready {
					return db.ErrAuthzPending
				}
				m, err := auth.Load(ctx, tx, tid, sub)
				if errors.Is(err, auth.ErrNoMembership) {
					return errDenied
				}
				if err != nil {
					return err
				}
				resp = &buffered{h: http.Header{}}
				who = &actor{Membership: m, SubjectID: sub, Corr: corrID(w), fx: fx}
				return fn(ctx, tx, *who, resp, r)
			})
		}
		err = run(fn)
		if err == nil {
			for _, op := range fx.ops {
				if _, err = s.Life.Op(ctx, tid, op.kind, op.target, op.detail); err != nil {
					break
				}
			}
		}
		if err == nil && fx.then != nil {
			then := fx.then
			fx.then = nil
			err = run(then)
		}
		if err != nil {
			s.auditDenial(ctx, rt, tid, who, r, err)
			s.writeErr(w, r, err)
			return
		}
		resp.flush(w) // only after COMMIT: a failed commit never leaks a success body
	}
}

// auditDenial records a refused mutation (ACCESS_DENIED / NOT_FOUND) of a
// known actor. Best effort: a failure is logged, never shown to the caller.
func (s *Service) auditDenial(ctx context.Context, rt route, tid string, who *actor, r *http.Request, cause error) {
	code := errCode(cause)
	if rt.action == "" || who == nil || (code != apierr.AccessDenied && code != apierr.NotFound) {
		return
	}
	ttype, target := "tenant", tid
	if rt.param != "" {
		if v := r.PathValue(rt.param); validUUID(v) {
			ttype, target = rt.target, v
		}
	}
	err := s.Scoper.InTenant(ctx, s.DB, tid, func(tx pgx.Tx) error {
		return auditEvent(ctx, tx, *who, rt.action, ttype, target, string(code))
	})
	if err != nil {
		s.Log.Error("deny audit failed", "correlation_id", who.Corr, "route", rt.pattern, "err", err)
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

// audit writes an allow audit.event (contract v1) to bb.outbox in the caller's transaction.
func audit(ctx context.Context, tx pgx.Tx, a actor, action, targetType, targetID string) error {
	return auditEvent(ctx, tx, a, action, targetType, targetID, "")
}

// auditEvent writes an audit.event; a non-empty reason makes it a denial.
// Payloads hold identifiers and codes only: never tokens, emails or bodies.
func auditEvent(ctx context.Context, tx pgx.Tx, a actor, action, targetType, targetID, reason string) error {
	var eventID string
	if err := tx.QueryRow(ctx, `SELECT gen_random_uuid()::text`).Scan(&eventID); err != nil {
		return err
	}
	ev := map[string]any{
		"event_id":       eventID,
		"schema_version": 1,
		"occurred_at":    time.Now().UTC().Format("2006-01-02T15:04:05.000000Z"),
		"tenant_id":      a.TenantID,
		"actor":          map[string]string{"type": a.auditType(), "id": a.MembershipID},
		"action":         action,
		"target":         map[string]string{"type": targetType, "id": targetID},
		"decision":       "allow",
		"correlation_id": a.Corr,
	}
	if reason != "" {
		ev["decision"], ev["reason_code"] = "deny", reason
	}
	return db.Enqueue(ctx, tx, "audit.event", eventID, ev)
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
