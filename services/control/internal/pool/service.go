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
// restore, retention) run in that same transaction through db.Lifecycle.OpTx
// (ledger receipt + bb.apply_entry), the only path the database accepts: the
// handler authorizes and queues them (actor.track), the wrapper applies them
// after the handler returned, so check and change see the same locks. Every request fails closed with DEPENDENCY_UNAVAILABLE
// while the authorization state is not reconciled with the revocation ledger.
package pool

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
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
	CursorKey []byte // >= 32 bytes; signs tenant-bound pagination cursors
	// AccountKey (>= 32 bytes) MACs the account codes of GET /v1/me that
	// POST /v1/members accepts; without it neither is offered.
	AccountKey []byte
	// Sup: the agent Supervisor's admin/auditor database roles for the kill
	// switch and the audit chain (nil: those routes are DEPENDENCY_UNAVAILABLE).
	Sup *SupervisorAccess
	// DPoP: when set, every request needs a DPoP-bound token and a valid proof
	// (RFC 9449); nil accepts bearer tokens (the API's earlier behaviour).
	DPoP *DPoP
	// DevicePage: devices per GET /v1/devices page (0 = db.MaxDevicePage).
	DeviceAdmin *DeviceAdmin // device state relay to bbkasdecide (nil: DEPENDENCY_UNAVAILABLE)
	DevicePage  int
	// Uploads enables the protected-upload routes (nil: DEPENDENCY_UNAVAILABLE).
	Uploads *UploadConfig
	Life    db.Lifecycle // bb_app pool + ledger writer: the only path for tracked changes
	StepUp  auth.StepUp  // required for invitation redemption (must be Valid)
	// ActionStepUp: required (via requireStepUp) for destructive or
	// privilege-granting actions; a shorter max age than StepUp. Zero = StepUp.
	ActionStepUp auth.StepUp
	Log          *slog.Logger

	// TrustedProxies: peers whose X-Forwarded-For is used for the client address.
	TrustedProxies []netip.Prefix

	// Shared rate limiter; nil means PGLimiter on DB (the buckets every
	// instance sees). Zero limits mean the Default* limits.
	Limiter                                                           Limiter
	RedeemPerSubject, RedeemPerAddr, AuthFailPerAddr, GuestPerSubject Limit

	once sync.Once
}

func (s *Service) limiter() Limiter {
	s.once.Do(func() {
		if s.Limiter == nil {
			s.Limiter = PGLimiter{DB: s.DB}
		}
		for _, l := range []struct {
			dst *Limit
			def Limit
		}{{&s.RedeemPerSubject, DefaultRedeemPerSubject}, {&s.RedeemPerAddr, DefaultRedeemPerAddr},
			{&s.AuthFailPerAddr, DefaultAuthFailPerAddr}, {&s.GuestPerSubject, DefaultGuestPerSubject}} {
			if *l.dst == (Limit{}) {
				*l.dst = l.def
			}
		}
	})
	return s.Limiter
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

// routes is the tenant-scoped route table (redemption and /v1/me are separate).
func (s *Service) routes() []route {
	return []route{
		{"GET /v1/workspaces", s.listWorkspaces, "", "", ""},
		{"PUT /v1/workspaces/{id}/ingestion-mode", s.setIngestionMode, "workspace.ingestion_mode", "workspace", "id"},
		{"GET /v1/members", s.listMembers, "", "", ""},
		{"POST /v1/members", s.addMember, "membership.add", "tenant", ""},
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
		{"POST /v1/assets/{id}/legal-hold", s.holdAsset, "asset.hold", "asset", "id"},
		{"POST /v1/assets/{id}/retention", s.extendRetention, "asset.retention", "asset", "id"},
		{"POST /v1/assets/{id}/purge", s.purgeAsset, "asset.purge", "asset", "id"},
		{"GET /v1/assets/{id}/grants", s.listAssetGrants, "", "", ""},
		{"POST /v1/assets/{id}/uploads", s.startUpload, "asset.version_upload_start", "asset", "id"},
		{"PUT /v1/uploads/{id}", s.putUpload, "asset.version_upload", "asset_version", "id"},
		{"GET /v1/assets/{id}/versions", s.listVersions, "", "", ""},
		{"GET /v1/assets/{id}/versions/{seq}/content", s.downloadContent, "asset.download", "asset", "id"},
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
		{"POST /v1/invitations/{id}/revoke", s.revokeInvitation, "invitation.revoke", "invitation", "id"},
		{"POST /v1/rooms/{id}/guests/{membership}/revoke", s.revokeGuest, "room.guest_revoke", "membership", "membership"},
		{"POST /v1/rooms/{id}/guests/{membership}/expiry", s.expireGuest, "room.guest_expiry", "membership", "membership"},
		{"GET /v1/rooms/{id}/guests", s.listRoomGuests, "", "", ""},
		{"GET /v1/rooms/{id}/invitations", s.listInvitations, "", "", ""},
		{"GET /v1/audit/events", s.listAudit, "", "", ""},
		{"GET /v1/security/overview", s.securityOverview, "", "", ""},
		{"GET /v1/devices", s.listDevices, "", "", ""},
		{"POST /v1/devices/{id}/state/{state}", s.setDeviceState, "device.state_change", "device", "id"},
		{"GET /v1/policies", s.listPolicies, "", "", ""},
		{"POST /v1/security/kill", s.killSwitch, "agent.kill", "tenant", ""},
		{"GET /v1/security/agent-audit", s.agentAudit, "", "", ""},
		{"POST /v1/rooms/{id}/questions", s.askQuestion, "question.create", "room", "id"},
		{"GET /v1/rooms/{id}/questions", s.listQuestions, "", "", ""},
		{"POST /v1/questions/{id}/answers", s.answerQuestion, "answer.create", "tenant", ""},
		{"POST /v1/answers/{id}/approve", s.approveAnswer, "answer.approve", "tenant", ""},
	}
}

// Step-up for sensitive actions: handlers call requireStepUp AFTER their own
// authorization and resource checks (so a caller without the role still gets
// ACCESS_DENIED/NOT_FOUND, audited), right before the change.
var errStepUp = errors.New("step-up required")

func requireStepUp(a actor) error {
	if !a.stepUp {
		return errStepUp
	}
	return nil
}

// challenge is the RFC 9470 step-up challenge, in the DPoP scheme when the
// API requires DPoP (RFC 9449 §7.1).
func (s *Service) challenge(st auth.StepUp) string {
	c := st.Challenge()
	if s.DPoP != nil {
		c = "DPoP" + strings.TrimPrefix(c, "Bearer")
	}
	return c
}

func (s *Service) actionStepUp() auth.StepUp {
	if s.ActionStepUp.Valid() == nil {
		return s.ActionStepUp
	}
	return s.StepUp
}

// MutatingActions lists the audit action of every mutating route, including
// redemption: each must emit an allow audit.event when it succeeds.
func (s *Service) MutatingActions() []string {
	out := []string{"invitation.redeem"}
	for _, rt := range s.routes() {
		if rt.action != "" {
			out = append(out, rt.action)
		}
	}
	return out
}

// Register adds every route of this package to mux.
func (s *Service) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /v1/me", s.getMe)
	mux.HandleFunc("POST /v1/invitations/redeem", s.redeemInvitation)
	for _, rt := range s.routes() {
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
		case "23503", "BB404": // reference to a row that is not in this tenant (RLS) or does not exist
			return apierr.NotFound
		case "23505", "BB409", "BB422", "40001", "40P01":
			return apierr.Conflict
		case "23514", "22P02", "22001", "22007", "22008", "BB400":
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
	stepUp    bool   // recent strong authentication (ActionStepUp) for this request
	Issuer    string // the authenticated identity (IdP issuer, subject)
	Subject   string
	AZP       string // the client the token was issued to
	JKT       string // DPoP key thumbprint the token is bound to ("" unbound)
	fx        *effects
}

// effects are what a handler asks to happen after it returned, in the same
// transaction: tracked changes through db.Lifecycle.OpTx, then (optionally) a
// continuation that writes the response. A continuation must not write
// anything (audit events belong in the handler, before the change).
type effects struct {
	ops     []trackedOp
	then    tenantHandler
	created []string // grants created with Lifecycle.CreateGrantTx: abandoned if the transaction fails
	members []string // memberships created with Lifecycle.CreateMembershipTx: abandoned likewise
	// after streams a body AFTER the buffered response (status, headers) was
	// flushed, i.e. after COMMIT and with the database connection released
	// (downloads). It must not touch the database.
	after func(w http.ResponseWriter)
	// onFail runs (best effort) when the request transaction did not commit:
	// it undoes side effects outside the database (a stored upload object).
	onFail []func()
	// post runs AFTER COMMIT, before the buffered response is flushed, with no
	// transaction or connection held: an external call whose answer is the
	// response (the device relay). It writes the response to w or returns an
	// error; it records its own audit event (new transaction).
	post func(ctx context.Context, w http.ResponseWriter) error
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

// authenticate verifies the bearer token. Only FAILED verifications touch
// the per-address auth-failure bucket: a valid token is never throttled by it,
// so failures from one address (a shared NAT or proxy) cannot lock out the
// valid users behind it. Once the bucket is empty, failures get 429 instead
// of 401.
func (s *Service) authenticate(w http.ResponseWriter, r *http.Request) (auth.Principal, string, bool) {
	s.limiter() // installs the default limits before they are read below
	raw, scheme := auth.AccessToken(r)
	if s.DPoP == nil && scheme != "Bearer" {
		raw = ""
	}
	p, err := s.Verifier.Verify(r.Context(), raw)
	if err == nil && s.DPoP == nil && p.JKT != "" {
		err = errDPoP // a key-bound token is never accepted as a plain bearer token
	}
	if err == nil && s.DPoP != nil {
		if err = s.DPoP.check(r, raw, scheme, p); errors.Is(err, errDPoPQuota) {
			// a valid token whose key or subject exceeded the proof quota: 429, and
			// the per-address failed-authentication bucket is not touched
			w.Header().Set("Retry-After", "10")
			apierr.Write(w, apierr.QuotaExceeded, corrID(w))
			return p, "", false
		} else if err != nil {
			w.Header().Set("WWW-Authenticate", dpopChallenge)
		}
	}
	if err != nil {
		if s.limited(w, r, "authfail|"+s.clientAddr(r), s.AuthFailPerAddr, true) {
			return p, "", false
		}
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
// memberships, then run the handler, its tracked changes and its continuation
// inside ONE scoped transaction after checking the authorization state and
// re-reading (and share-locking) the active membership there. Denials of
// mutations are audited (decision deny) in their own transaction, because the
// handler's transaction is rolled back.
func (s *Service) tenant(rt route) http.HandlerFunc {
	fn := rt.fn
	return func(w http.ResponseWriter, r *http.Request) {
		p, sub, ok := s.authenticate(w, r)
		if !ok {
			return
		}
		strong := s.actionStepUp().Satisfied(p, time.Now())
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
		// Guest rate limit BEFORE the request transaction: the limiter needs a
		// database connection of its own, and taking it while holding the
		// request's connection can starve the pool (every request waiting for a
		// second connection). The role is read in a short transaction of its own;
		// the request transaction re-reads the membership anyway.
		var guest bool
		if err := s.Scoper.InTenant(ctx, s.DB, tid, func(tx pgx.Tx) error {
			m, err := auth.Load(ctx, tx, tid, sub)
			guest = err == nil && m.Role == "guest"
			if errors.Is(err, auth.ErrNoMembership) {
				return nil
			}
			return err
		}); err != nil {
			s.writeErr(w, r, err)
			return
		}
		if guest && s.limited(w, r, "guest|"+tid+"|"+sub+"|"+rt.pattern, s.GuestPerSubject, true) {
			return
		}
		// Routes with a large request body (ciphertext upload): claim the
		// operation in a short transaction, then read the body OUTSIDE any
		// transaction (no connection or row lock held during the transfer),
		// then run the handler in the request transaction as usual.
		if newPhase := s.preBody(rt.pattern); newPhase != nil {
			pre := newPhase()
			var claimer *actor
			err := s.Scoper.InTenant(ctx, s.DB, tid, func(tx pgx.Tx) error {
				a, err := s.loadActor(ctx, tx, tid, sub, p, corrID(w), &effects{}, strong)
				if err != nil {
					return err
				}
				claimer = &a
				return pre.claim(ctx, tx, a, r)
			})
			if err != nil {
				// The body was not read: close the connection deliberately rather
				// than draining up to 80 MiB (the client sees the answer, then
				// a closed connection; it must not retry the same transfer blindly).
				w.Header().Set("Connection", "close")
				if errors.Is(err, errStepUp) {
					w.Header().Set("WWW-Authenticate", s.challenge(s.actionStepUp()))
					apierr.Write(w, apierr.AuthRequired, corrID(w))
					return
				}
				s.auditDenial(ctx, rt, tid, claimer, r, err)
				s.writeErr(w, r, err)
				return
			}
			nr, release, err := pre.spool(w, r)
			if err != nil {
				// a body that is truncated, too long, timed out or not the declared
				// ciphertext is audited too (the claim was authorized)
				s.auditRefusal(context.WithoutCancel(ctx), rt, tid, claimer, r, errCode(err))
				pre.release(context.WithoutCancel(ctx), tid)
				w.Header().Set("Connection", "close")
				s.writeErr(w, r, err)
				return
			}
			defer release()
			r = nr
			defer pre.release(context.WithoutCancel(ctx), tid) // no-op once the upload completed
			// The transfer may have taken minutes: step-up freshness is judged
			// again at publish time (role and client are re-read by the handler).
			strong = s.actionStepUp().Satisfied(p, time.Now())
		}
		var resp *buffered
		var who *actor
		fx := &effects{}
		appended := false
		// ONE transaction: authorization state, membership (share-locked, see
		// auth.Load), the handler's checks and writes, then the tracked changes
		// through Lifecycle.CheckTx/OpTx, then the continuation. The handler does
		// every fallible check and its audit write BEFORE the first OpTx; after
		// it only the response read and COMMIT remain (an error there is
		// "outcome unknown": the ledger entry still takes effect).
		// Exception, grant creation (DATA-05): the handler calls CreateGrantTx
		// itself and then writes the audit event, because the event names the
		// new grant id. Every grant in fx.created is abandoned in the ledger
		// (AbandonGrant) if anything after its creation fails, so a failed
		// request can never leave an effective grant behind.
		err = s.Scoper.InTenant(ctx, s.DB, tid, func(tx pgx.Tx) error {
			a, err := s.loadActor(ctx, tx, tid, sub, p, corrID(w), fx, strong)
			if err != nil {
				return err
			}
			resp = &buffered{h: http.Header{}}
			who = &a
			if err := fn(ctx, tx, *who, resp, r); err != nil {
				return err
			}
			for _, op := range fx.ops {
				if _, err := s.Life.CheckTx(ctx, tx, op.kind, op.target, op.detail); err != nil {
					return err
				}
			}
			for _, op := range fx.ops {
				if _, err := s.Life.OpTx(ctx, tx, tid, op.kind, op.target, op.detail); err != nil {
					appended = appended || errors.Is(err, db.ErrOutcomeUnknown)
					return err
				}
				appended = true
			}
			if fx.then != nil {
				return fx.then(ctx, tx, *who, resp, r)
			}
			return nil
		})
		if err != nil {
			for _, f := range fx.onFail {
				f()
			}
			s.abandon(ctx, tid, fx.created, corrID(w))
			for _, m := range fx.members {
				if aerr := s.Life.AbandonMembership(context.WithoutCancel(ctx), tid, m); aerr != nil {
					s.Log.Error("abandoning membership failed: its create entry stays in the ledger", "correlation_id", corrID(w), "membership", m, "err", aerr)
				}
			}
			appended = appended || len(fx.created) > 0 || len(fx.members) > 0
		}
		if err != nil && appended && !errors.Is(err, db.ErrOutcomeUnknown) {
			err = fmt.Errorf("%w: %v", db.ErrOutcomeUnknown, err)
		}
		if err != nil {
			if errors.Is(err, errStepUp) {
				w.Header().Set("WWW-Authenticate", s.challenge(s.actionStepUp()))
				apierr.Write(w, apierr.AuthRequired, corrID(w))
				return
			}
			s.auditDenial(ctx, rt, tid, who, r, err)
			s.writeErr(w, r, err)
			return
		}
		if fx.post != nil {
			if err := fx.post(ctx, resp); err != nil {
				s.writeErr(w, r, err)
				return
			}
		}
		resp.flush(w) // only after COMMIT: a failed commit never leaks a success body
		if fx.after != nil {
			fx.after(w)
		}
	}
}

// loadActor: authorization state ready, the active membership (share-locked)
// and its ledger backing (VerifyActorTx), in tx.
func (s *Service) loadActor(ctx context.Context, tx pgx.Tx, tid, sub string, p auth.Principal, corr string, fx *effects, strong bool) (actor, error) {
	var ready bool
	if err := tx.QueryRow(ctx, `SELECT pool.authz_ready()`).Scan(&ready); err != nil {
		return actor{}, err
	}
	if !ready {
		return actor{}, db.ErrAuthzPending
	}
	m, err := auth.Load(ctx, tx, tid, sub)
	if errors.Is(err, auth.ErrNoMembership) {
		return actor{}, errDenied
	}
	if err != nil {
		return actor{}, err
	}
	// DATA-06 review R1: the acting membership must be backed by the
	// revocation ledger, bound to the token's identity and its role;
	// the main database alone (a DBA) can forge, leave pending or
	// escalate a row. Checked online for every tenant request.
	if err := s.Life.VerifyActorTx(ctx, tx, tid, p.Issuer, p.Subject, m.MembershipID); errors.Is(err, db.ErrActorNotLedgered) {
		return actor{}, errDenied
	} else if err != nil {
		return actor{}, err
	}
	return actor{Membership: m, SubjectID: sub, Corr: corr, fx: fx, stepUp: strong, Issuer: p.Issuer, Subject: p.Subject, AZP: p.AZP, JKT: p.JKT}, nil
}

// abandon records in the ledger that grants created in a transaction that did
// not commit must never become effective (DATA-05 AbandonGrant).
func (s *Service) abandon(ctx context.Context, tenant string, grants []string, corr string) {
	for _, g := range grants {
		if err := s.Life.AbandonGrant(context.WithoutCancel(ctx), tenant, g); err != nil {
			s.Log.Error("abandoning grant failed: its create entry stays in the ledger", "correlation_id", corr, "grant", g, "err", err)
		}
	}
}

// auditDenial records a refused mutation (ACCESS_DENIED / NOT_FOUND) of a
// known actor. Best effort: a failure is logged, never shown to the caller.
func (s *Service) auditDenial(ctx context.Context, rt route, tid string, who *actor, r *http.Request, cause error) {
	code := errCode(cause)
	if code != apierr.AccessDenied && code != apierr.NotFound {
		return
	}
	s.auditRefusal(ctx, rt, tid, who, r, code)
}

// auditRefusal records a refused request with its error code (any code).
func (s *Service) auditRefusal(ctx context.Context, rt route, tid string, who *actor, r *http.Request, code apierr.Code) {
	if rt.action == "" || who == nil {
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
	p, sub, ok := s.authenticate(w, r)
	if !ok {
		return
	}
	ms, err := s.resolver().Memberships(r.Context(), sub)
	if err != nil {
		s.writeErr(w, r, err)
		return
	}
	out := map[string]any{"memberships": ms}
	if c := s.accountCode(p.Issuer, p.Subject, time.Now()); c != "" {
		out["account_code"] = c
	}
	writeJSON(w, http.StatusOK, out)
}

// ---- audit ------------------------------------------------------------------

// audit writes an allow audit.event (contract v1) to bb.outbox in the caller's transaction.
func audit(ctx context.Context, tx pgx.Tx, a actor, action, targetType, targetID string) error {
	return auditEvent(ctx, tx, a, action, targetType, targetID, "")
}

// auditEvent writes an audit.event; a non-empty reason makes it a denial.
// Payloads hold identifiers and codes only: never tokens, emails or bodies.
func auditEvent(ctx context.Context, tx pgx.Tx, a actor, action, targetType, targetID, reason string) error {
	return auditEventDetails(ctx, tx, a, action, targetType, targetID, reason, nil)
}

// auditEventDetails: auditEvent with the schema's closed "details" (enumerated values only).
func auditEventDetails(ctx context.Context, tx pgx.Tx, a actor, action, targetType, targetID, reason string, details map[string]string) error {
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
	if len(details) > 0 {
		ev["details"] = details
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
