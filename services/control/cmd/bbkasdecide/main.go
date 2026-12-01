// Command bbkasdecide is the control-plane key-release decision endpoint for the
// BLACKBOX KAS gateway (workstream B, ADR-0006 rev 2). DEV SLICE: it exists so the
// gateway never holds database credentials. It is deliberately minimal:
//
//	POST /v1/kas/capability      mTLS client "bb-ent-gateway" only (ADR-0011)
//	     {"access_token","dpop","tenant","asset"} -> {"access_token","token_type":"DPoP","expires_in"}
//	     the END USER's IdP token + DPoP proof are verified HERE, then bb.access_allowed;
//	     the KAS capability is bound to the user's DPoP key, subject, tenant and asset
//	POST /v1/kas/admin-token     mTLS client "bb-ent-gateway" only; admin service account proof
//	POST /v1/kas/recheck         mTLS client "bb-ent-gateway" only: execution-time re-check
//	     {"capability"} -> {"allow":bool}; the subject, tenant and asset come from a
//	     capability this process signed, never from the gateway
//	     503 {"reason":"AUTHZ_PENDING"} when bb.access_allowed fails closed (BB503)
//	POST /v1/admin/grants/revoke mTLS client "bb-ent-admin" only
//	     {"tenant","grant"} -> {"result":"change"|"noop"} via db.Lifecycle.RevokeGrant (ledgered)
//	POST /v1/devices/enroll      mTLS client "bb-ent-gateway" only (relayed end-user proof)
//	     {"access_token","dpop","tenant","public_jwk"} -> {"device_id","state"}: registers the
//	     user's DPoP public key as a PENDING device of their membership (db.Lifecycle.EnrollDevice)
//	POST /v1/admin/devices/{tenant}/{device}/state/{state}   mTLS client "bb-ent-admin" AND an
//	     administrator's IdP token + DPoP proof over POST {gateway}/bb/v1/admin/devices/{tenant}/{device}/state/{state}
//	     (token of BBKD_IDP_CLIENTS/BBKD_IDP_AUDIENCE, or of the device-admin-only list
//	     BBKD_ADMIN_IDP_CLIENTS/BBKD_ADMIN_IDP_AUDIENCE, e.g. the web console relayed by control)
//	     (the proof's htu binds tenant, device and target state); body {"access_token","dpop"} -> {"result"}.
//	     The person must be a ledger-verified owner/admin of that tenant (db.Lifecycle.TenantAdmin →
//	     VerifyActor) and not the device's owner; approval ledgers the device digest.
//	GET  /v1/admin/devices/{tenant}?after=<device>&limit=<n>   same two factors (proof over GET
//	     {gateway}/bb/v1/admin/devices/{tenant}; Authorization: DPoP + DPoP headers) ->
//	     {"devices":[...],"next_after":"<device>"|""} with owner, key thumbprint, state
//
// Device binding (BBKD_DEVICE_BINDING=required): a capability is minted, and a recheck
// allows, only when the DPoP key it is bound to is an APPROVED device of the user's
// membership (row and ledger agree; db.Lifecycle.DeviceState). Denials carry
// DEVICE_NOT_ENROLLED, DEVICE_UNAPPROVED (pending/suspended) or DEVICE_REVOKED.
// BBKD_ENV gates dev-only escape hatches: only exactly "dev" or "test" is non-production;
// anything else (unset, "prod", typos) is production, where BBKD_DEVICE_BINDING=disabled-dev-only
// is refused.
// Contract: packages/contracts/kas-openapi.yaml.
//
//	GET  /v1/healthz             any verified client
//
// A second, PUBLIC TLS listener (no client certificate) serves only the capability issuer's
// OIDC discovery document and JWKS, which upstream KAS needs to verify capabilities.
//
//	bbkasdecide serve            (env BBKD_*: see serveConfig)
//	bbkasdecide reconcile        reconciler loop (owner pool), see reconcileLoop
//	bbkasdecide bootstrap        dev-only database bootstrap, see devbootstrap.go
//	bbkasdecide anchor-bootstrap first rollback-anchor checkpoint (one-time human action), see anchor.go
//
// The decision is exactly db.Lifecycle.AccessAllowed (bb.access_allowed): it fails
// closed unless the database is reconciled with the revocation ledger. Tenant and asset
// are those the end user's proof (or the capability) names; the membership is looked up
// (bb.lookup_subject, read-only: no row is ever created here) from (issuer, subject)
// INSIDE that tenant, so a subject without a membership in that tenant is denied
// (shared contract v1 §2).
package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/anchorwire"
	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/kascap"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/EyalWorkNow/blackbox/services/internal/pgtls"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
)

const (
	// GatewayClient and AdminClient are the only accepted mTLS client identities (CN + DNS SAN).
	GatewayClient = "bb-ent-gateway"
	AdminClient   = "bb-ent-admin"
	maxBody       = 4096
)

var (
	uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: bbkasdecide serve|reconcile|bootstrap|anchor-bootstrap")
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	var err error
	switch os.Args[1] {
	case "serve":
		err = serve(ctx, log)
	case "reconcile":
		err = reconcileLoop(ctx, log)
	case "bootstrap":
		err = devBootstrap(ctx, os.Stdout)
	case "anchor-bootstrap":
		err = anchorBootstrap(ctx, log)
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Error("bbkasdecide failed", "cmd", os.Args[1], "error", err.Error())
		os.Exit(2)
	}
}

// secretKeys are read from <KEY>_FILE outside dev/test (a value in the environment is visible to anyone
// who can inspect the process or container); the file follows the anchor's secret-file rules.
var secretKeys = map[string]bool{"BBKD_SCOPE_KEY": true, "BBKD_LEDGER_KEY": true, "BBKD_LEDGER_STATE_KEY": true}

func need(keys ...string) (map[string]string, error) {
	m := map[string]string{}
	prod := deployEnv(os.Getenv("BBKD_ENV")) == "prod"
	for _, k := range keys {
		v := os.Getenv(k)
		if f := os.Getenv(k + "_FILE"); f != "" {
			if v != "" {
				return nil, fmt.Errorf("set %s or %s_FILE, not both", k, k)
			}
			b, err := anchorwire.ReadSecretFile(f)
			if err != nil {
				return nil, fmt.Errorf("%s_FILE: %w", k, err)
			}
			v = strings.TrimSpace(string(b))
		} else if prod && secretKeys[k] && v != "" {
			return nil, fmt.Errorf("%s must be given as %s_FILE (a 0600 file) outside BBKD_ENV=dev|test", k, k)
		}
		if v == "" {
			return nil, fmt.Errorf("missing required configuration %s", k)
		}
		// Outside dev/test every database connection must verify the server
		// (parsed by pgx, shared helper; no substring matching).
		if prod && strings.HasSuffix(k, "_DSN") && pgtls.VerifyFull(v) != nil {
			return nil, fmt.Errorf("%s must use sslmode=verify-full outside BBKD_ENV=dev|test", k)
		}
		m[k] = v
	}
	return m, nil
}

func hexKey(name, v string) ([]byte, error) {
	b, err := hex.DecodeString(v)
	if err != nil || len(b) < 32 {
		return nil, fmt.Errorf("%s must be >= 32 bytes, hex", name)
	}
	return b, nil
}

// Decider is the decision surface used by the handler (the DB in production, a fake in unit tests).
type Decider interface {
	Allowed(ctx context.Context, issuer, subject, tenant, asset, action string) (bool, error)
	// DenyReason refines a denial for the user's message only (ACCESS_REVOKED,
	// POLICY_EXPIRED, else ACCESS_DENIED). It never turns a denial into an allow.
	DenyReason(ctx context.Context, issuer, subject, tenant, asset string) string
	Classification(ctx context.Context, tenant, asset string) (string, error)
	Revoke(ctx context.Context, tenant, grant string) (string, error)
	// Device returns the effective db.Device* state of the user's device with key jkt.
	Device(ctx context.Context, issuer, subject, tenant, jkt string) (string, error)
	Enroll(ctx context.Context, issuer, subject, tenant string, canonicalJWK []byte) (id, state string, err error)
	// Admin returns the administrator membership of (issuer, subject) in tenant, "" if none.
	Admin(ctx context.Context, issuer, subject, tenant string) (string, error)
	// SetDevice: "approved" ledgers the device digest (approver may not own it); else the state.
	SetDevice(ctx context.Context, tenant, device, state, approver string) (string, error)
	ListDevices(ctx context.Context, tenant, after string, limit int) ([]db.DeviceInfo, error)
}

type dbDecider struct {
	lc db.Lifecycle
}

// decisionTimeout bounds one key-release decision, including a wait for the
// rollback anchor's refresh: past it the decision fails closed.
const decisionTimeout = 10 * time.Second

// member looks up (read-only) the membership of (issuer, subject) in tenant ("" if none).
func (d dbDecider) member(ctx context.Context, issuer, subject, tenant string) (string, error) {
	var mem string
	err := d.lc.Sc.InTenant(ctx, d.lc.Pool, tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT m.id::text FROM bb.memberships m WHERE m.tenant_id = $1 AND m.subject_id = bb.lookup_subject($2, $3)`,
			tenant, issuer, subject).Scan(&mem)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	return mem, err
}

// Allowed looks up the membership of (issuer, subject) in tenant and asks bb.access_allowed.
func (d dbDecider) Allowed(ctx context.Context, issuer, subject, tenant, asset, action string) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, decisionTimeout)
	defer cancel()
	mem, err := d.member(ctx, issuer, subject, tenant)
	if err != nil || mem == "" {
		return false, err
	}
	return d.lc.AccessAllowedAs(ctx, tenant, issuer, subject, asset, mem, action) // the grant digest binds the token's identity
}

// DenyReason reads the main database only; it is used for the message after a deny.
func (d dbDecider) DenyReason(ctx context.Context, issuer, subject, tenant, asset string) string {
	mem, err := d.member(ctx, issuer, subject, tenant)
	if err != nil || mem == "" {
		return "ACCESS_DENIED"
	}
	var revoked, expired bool
	err = d.lc.Sc.InTenant(ctx, d.lc.Pool, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT coalesce(bool_or(g.revoked_at IS NOT NULL), false),
			coalesce(bool_or(g.revoked_at IS NULL AND g.expires_at <= pg_catalog.now()), false)
			FROM bb.grants g WHERE g.tenant_id = $1 AND g.asset_id = $2 AND g.membership_id = $3`, tenant, asset, mem).Scan(&revoked, &expired)
	})
	switch {
	case err != nil:
		return "ACCESS_DENIED"
	case revoked:
		return "ACCESS_REVOKED"
	case expired:
		return "POLICY_EXPIRED"
	}
	return "ACCESS_DENIED"
}

func (d dbDecider) Device(ctx context.Context, issuer, subject, tenant, jkt string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, decisionTimeout)
	defer cancel()
	mem, err := d.member(ctx, issuer, subject, tenant)
	if err != nil {
		return "", err
	}
	if mem == "" {
		return noMembership, nil // not a member of this tenant: a plain ACCESS_DENIED
	}
	return d.lc.DeviceState(ctx, tenant, mem, issuer, subject, jkt)
}

func (d dbDecider) Admin(ctx context.Context, issuer, subject, tenant string) (string, error) {
	return d.lc.TenantAdmin(ctx, tenant, issuer, subject)
}

func (d dbDecider) ListDevices(ctx context.Context, tenant, after string, limit int) ([]db.DeviceInfo, error) {
	return d.lc.ListDevices(ctx, tenant, after, limit)
}

func (d dbDecider) Enroll(ctx context.Context, issuer, subject, tenant string, canonicalJWK []byte) (string, string, error) {
	mem, err := d.member(ctx, issuer, subject, tenant)
	if err != nil {
		return "", "", err
	}
	if mem == "" {
		return "", "", errNoMembership
	}
	return d.lc.EnrollDevice(ctx, tenant, mem, canonicalJWK)
}

func (d dbDecider) SetDevice(ctx context.Context, tenant, device, state, approver string) (string, error) {
	if state == db.DeviceApproved {
		return d.lc.ApproveDevice(ctx, tenant, device, approver)
	}
	return d.lc.SetDeviceState(ctx, tenant, device, state)
}

var errNoMembership = errors.New("no membership in this tenant")

// noMembership is the device "state" of a person who is not a member of the tenant.
const noMembership = "no_membership"

// Classification returns the asset's registered classification (the capability's bb_clearance).
func (d dbDecider) Classification(ctx context.Context, tenant, asset string) (string, error) {
	var c string
	err := d.lc.Sc.InTenant(ctx, d.lc.Pool, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT classification FROM bb.assets WHERE tenant_id = $1 AND id = $2`, tenant, asset).Scan(&c)
	})
	return c, err
}

func (d dbDecider) Revoke(ctx context.Context, tenant, grant string) (string, error) {
	return d.lc.RevokeGrant(ctx, tenant, grant)
}

// clientID returns the verified client certificate identity. The TLS layer already
// verified the chain against the dev CA (RequireAndVerifyClientCert); here the CN and a
// DNS SAN must agree, so one certificate cannot carry two identities.
func clientID(r *http.Request) string {
	if r.TLS == nil || len(r.TLS.VerifiedChains) == 0 || len(r.TLS.VerifiedChains[0]) == 0 {
		return ""
	}
	c := r.TLS.VerifiedChains[0][0]
	if !slices.Contains(c.DNSNames, c.Subject.CommonName) {
		return ""
	}
	return c.Subject.CommonName
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func decode(r *http.Request, dst any) error {
	dec := json.NewDecoder(io.LimitReader(r.Body, maxBody))
	dec.DisallowUnknownFields()
	return dec.Decode(dst)
}

// Options are deployment choices of the handler.
type Options struct {
	// DeviceBindingDisabled: mint capabilities without an approved device (dev only;
	// BBKD_DEVICE_BINDING=disabled-dev-only). The zero value requires a device.
	DeviceBindingDisabled bool
}

// deviceReason maps a device state to a denial code ("" = approved).
func deviceReason(state string) string {
	switch state {
	case db.DeviceApproved:
		return ""
	case noMembership:
		return "ACCESS_DENIED"
	case db.DeviceRevoked:
		return "DEVICE_REVOKED"
	case db.DeviceUnknown:
		return "DEVICE_NOT_ENROLLED"
	default:
		return "DEVICE_UNAPPROVED"
	}
}

// Handler is the complete mTLS HTTP surface with device binding required.
func Handler(d Decider, ca *kascap.Authority, idpIssuer string, log *slog.Logger) http.Handler {
	return HandlerWith(d, ca, idpIssuer, log, Options{})
}

// HandlerWith is Handler with explicit options. ca may be nil (capability endpoints then refuse).
func HandlerWith(d Decider, ca *kascap.Authority, idpIssuer string, log *slog.Logger, opt Options) http.Handler {
	mux := http.NewServeMux()
	capability(mux, d, ca, idpIssuer, log, opt)
	devices(mux, d, ca, idpIssuer, log)
	mux.HandleFunc("GET /v1/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/kas/recheck", func(w http.ResponseWriter, r *http.Request) {
		if ca == nil || clientID(r) != GatewayClient {
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "ACCESS_DENIED"})
			return
		}
		var in struct{ Capability string }
		if err := decode(r, &in); err != nil || in.Capability == "" || len(in.Capability) > 8192 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
			return
		}
		c, err := ca.VerifyCapability(in.Capability)
		if err != nil {
			log.Warn("recheck refused: not a valid capability", "error", err.Error())
			writeJSON(w, http.StatusUnauthorized, map[string]string{"reason": "AUTH_REQUIRED"})
			return
		}
		ok, err := d.Allowed(r.Context(), idpIssuer, c.Subject, c.Tenant, c.Asset, "view")
		if ok && err == nil && !opt.DeviceBindingDisabled {
			// Device revoked inside the capability lifetime: the execution-time re-check denies.
			var st string
			if st, err = d.Device(r.Context(), idpIssuer, c.Subject, c.Tenant, c.JKT); err == nil && deviceReason(st) != "" {
				log.Info("recheck: device not approved", "tenant", c.Tenant, "state", st)
				ok = false
			}
		}
		switch {
		case errors.Is(err, db.ErrAuthzPending):
			log.Warn("decision pending: authorization state not reconciled or rollback anchor check failed", "tenant", c.Tenant, "error", err.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "AUTHZ_PENDING"})
		case err != nil:
			log.Error("decision failed", "error", err.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "DEPENDENCY_UNAVAILABLE"})
		default:
			log.Info("recheck", "tenant", c.Tenant, "asset", c.Asset, "allow", ok)
			writeJSON(w, http.StatusOK, map[string]bool{"allow": ok})
		}
	})
	mux.HandleFunc("POST /v1/admin/grants/revoke", func(w http.ResponseWriter, r *http.Request) {
		if clientID(r) != AdminClient {
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "ACCESS_DENIED"})
			return
		}
		var in struct{ Tenant, Grant string }
		if err := decode(r, &in); err != nil || !uuidRe.MatchString(in.Tenant) || !uuidRe.MatchString(in.Grant) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
			return
		}
		res, err := d.Revoke(r.Context(), in.Tenant, in.Grant)
		if err != nil {
			log.Error("revoke failed", "error", err.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "DEPENDENCY_UNAVAILABLE"})
			return
		}
		log.Info("grant revoked via ledger", "tenant", in.Tenant, "grant", in.Grant, "result", res)
		writeJSON(w, http.StatusOK, map[string]string{"result": res})
	})
	return mux
}

// capability registers the ADR-0011 endpoints. Both require the gateway's mTLS identity AND
// an end-user proof that this process verifies itself; neither trusts any identity claim
// made by the gateway.
func capability(mux *http.ServeMux, d Decider, ca *kascap.Authority, idpIssuer string, log *slog.Logger, opt Options) {
	type in struct {
		AccessToken string `json:"access_token"`
		DPoP        string `json:"dpop"`
		Tenant      string `json:"tenant"`
		Asset       string `json:"asset"`
	}
	read := func(w http.ResponseWriter, r *http.Request, needAsset bool) (*in, bool) {
		if clientID(r) != GatewayClient || ca == nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "ACCESS_DENIED"})
			return nil, false
		}
		var v in
		if err := decode(r, &v); err != nil || v.AccessToken == "" || len(v.AccessToken) > 8192 || v.DPoP == "" || len(v.DPoP) > 4096 ||
			(needAsset && (!uuidRe.MatchString(v.Tenant) || !uuidRe.MatchString(v.Asset))) || (!needAsset && (v.Tenant != "" || v.Asset != "")) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
			return nil, false
		}
		return &v, true
	}
	grant := func(w http.ResponseWriter, tok, jti string) {
		writeJSON(w, http.StatusOK, map[string]any{"access_token": tok, "token_type": "DPoP", "expires_in": capTTLSeconds, "jti": jti})
	}
	mux.HandleFunc("POST /v1/kas/capability", func(w http.ResponseWriter, r *http.Request) {
		v, ok := read(w, r, true)
		if !ok {
			return
		}
		u, err := ca.VerifyUser(r.Context(), v.AccessToken, v.DPoP, kascap.CapabilityPath+"/"+v.Tenant+"/"+v.Asset)
		if err != nil {
			log.Warn("capability refused: end-user proof", "tenant", v.Tenant, "asset", v.Asset, "error", err.Error())
			writeJSON(w, http.StatusUnauthorized, map[string]string{"reason": "AUTH_REQUIRED"})
			return
		}
		// Device first: the capability will be bound to this DPoP key (cnf.jkt), so the
		// key must be an approved device of this user's membership in this tenant.
		if !opt.DeviceBindingDisabled {
			st, err := d.Device(r.Context(), idpIssuer, u.Subject, v.Tenant, u.JKT)
			if !decisionOK(w, log, v.Tenant, err) {
				return
			}
			if rc := deviceReason(st); rc != "" {
				log.Info("capability denied: device", "tenant", v.Tenant, "subject", u.Subject, "state", st, "cnf_jkt", u.JKT)
				writeJSON(w, http.StatusForbidden, map[string]string{"reason": rc})
				return
			}
		}
		allowed, err := d.Allowed(r.Context(), idpIssuer, u.Subject, v.Tenant, v.Asset, "view")
		if !decisionOK(w, log, v.Tenant, err) {
			return
		}
		if !allowed {
			rc := d.DenyReason(r.Context(), idpIssuer, u.Subject, v.Tenant, v.Asset)
			log.Info("capability denied", "tenant", v.Tenant, "asset", v.Asset, "subject", u.Subject, "reason", rc)
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": rc})
			return
		}
		cls, err := d.Classification(r.Context(), v.Tenant, v.Asset)
		if err != nil {
			log.Error("capability: asset classification unavailable", "error", err.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "DEPENDENCY_UNAVAILABLE"})
			return
		}
		// Record the proof only now: denied requests never occupy the replay cache (ADR-0011 R1).
		if err := ca.Commit(u); err != nil {
			log.Warn("capability refused: proof replay or quota", "tenant", v.Tenant, "error", err.Error())
			writeJSON(w, http.StatusUnauthorized, map[string]string{"reason": "AUTH_REQUIRED"})
			return
		}
		tok, jti, err := ca.MintKAS(u, v.Tenant, v.Asset, cls)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"reason": "INTERNAL"})
			return
		}
		log.Info("capability issued", "tenant", v.Tenant, "asset", v.Asset, "subject", u.Subject, "jti", jti, "cnf_jkt", u.JKT)
		grant(w, tok, jti)
	})
	mux.HandleFunc("POST /v1/kas/admin-token", func(w http.ResponseWriter, r *http.Request) {
		v, ok := read(w, r, false)
		if !ok {
			return
		}
		u, err := ca.VerifyAdmin(r.Context(), v.AccessToken, v.DPoP)
		var tok, jti string
		if err == nil {
			_, _, err = ca.MintAdmin(u) // client/role check before the proof is recorded
		}
		if err == nil {
			err = ca.Commit(u)
		}
		if err == nil {
			tok, jti, err = ca.MintAdmin(u)
		}
		if err != nil {
			log.Warn("admin token refused", "error", err.Error())
			writeJSON(w, http.StatusUnauthorized, map[string]string{"reason": "AUTH_REQUIRED"})
			return
		}
		log.Info("admin token issued", "subject", u.Subject, "jti", jti)
		grant(w, tok, jti)
	})
}

// decisionOK writes the fail-closed answer for a decision error and reports whether to go on.
func decisionOK(w http.ResponseWriter, log *slog.Logger, tenant string, err error) bool {
	switch {
	case errors.Is(err, db.ErrAuthzPending):
		log.Warn("capability pending: authorization state not reconciled or rollback anchor check failed", "tenant", tenant, "error", err.Error())
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "AUTHZ_PENDING"})
		return false
	case err != nil:
		log.Error("capability decision failed", "error", err.Error())
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "DEPENDENCY_UNAVAILABLE"})
		return false
	}
	return true
}

// canonicalDeviceKey returns the RFC 7638 canonical form of a public P-256 JWK (the
// bytes whose SHA-256 is the key's thumbprint). Private keys and other curves are refused.
func canonicalDeviceKey(raw json.RawMessage) ([]byte, error) {
	k, err := jwk.ParseKey(raw)
	if err != nil {
		return nil, err
	}
	ec, ok := k.(jwk.ECDSAPublicKey) // a private JWK parses as ECDSAPrivateKey: refused
	if !ok || ec.Crv() != jwa.P256 || len(ec.X()) != 32 || len(ec.Y()) != 32 {
		return nil, errors.New("device key must be a public EC P-256 JWK")
	}
	b64 := base64.RawURLEncoding.EncodeToString
	// Lexicographic member order without whitespace (RFC 7638 §3.2): crv, kty, x, y.
	return []byte(`{"crv":"P-256","kty":"EC","x":"` + b64(ec.X()) + `","y":"` + b64(ec.Y()) + `"}`), nil
}

var deviceStates = []string{db.DeviceApproved, db.DeviceSuspended, db.DeviceRevoked}

// devices registers device enrollment (relayed end-user proof) and the admin state change.
func devices(mux *http.ServeMux, d Decider, ca *kascap.Authority, idpIssuer string, log *slog.Logger) {
	mux.HandleFunc("POST /v1/devices/enroll", func(w http.ResponseWriter, r *http.Request) {
		if id := clientID(r); id != GatewayClient || ca == nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "ACCESS_DENIED"})
			return
		}
		var v struct {
			AccessToken string          `json:"access_token"`
			DPoP        string          `json:"dpop"`
			Tenant      string          `json:"tenant"`
			PublicJWK   json.RawMessage `json:"public_jwk"`
		}
		if err := decode(r, &v); err != nil || v.AccessToken == "" || len(v.AccessToken) > 8192 || v.DPoP == "" || len(v.DPoP) > 4096 || !uuidRe.MatchString(v.Tenant) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
			return
		}
		pub, err := canonicalDeviceKey(v.PublicJWK)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
			return
		}
		u, err := ca.VerifyUser(r.Context(), v.AccessToken, v.DPoP, kascap.DeviceEnrollPath+"/"+v.Tenant)
		if err != nil {
			log.Warn("enrollment refused: end-user proof", "tenant", v.Tenant, "error", err.Error())
			writeJSON(w, http.StatusUnauthorized, map[string]string{"reason": "AUTH_REQUIRED"})
			return
		}
		// Only the key that signed the proof (the token's cnf.jkt) can be enrolled.
		if db.KeyThumbprint(pub) != u.JKT {
			log.Warn("enrollment refused: key is not the proof key", "tenant", v.Tenant)
			writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
			return
		}
		if err := ca.Commit(u); err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"reason": "AUTH_REQUIRED"})
			return
		}
		id, st, err := d.Enroll(r.Context(), idpIssuer, u.Subject, v.Tenant, pub)
		switch {
		case errors.Is(err, errNoMembership):
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "ACCESS_DENIED"})
			return
		case errors.Is(err, db.ErrMembershipInactive):
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "MEMBERSHIP_INACTIVE"})
			return
		case errors.Is(err, db.ErrTooManyDevices):
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "DEVICE_LIMIT"})
			return
		case err != nil:
			log.Error("enrollment failed", "error", err.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "DEPENDENCY_UNAVAILABLE"})
			return
		}
		log.Info("device enrolled", "tenant", v.Tenant, "subject", u.Subject, "device", id, "state", st, "cnf_jkt", u.JKT)
		writeJSON(w, http.StatusOK, map[string]string{"device_id": id, "state": st})
	})
	// admin verifies both factors of a device-administration request: the bb-ent-admin mTLS
	// identity and an administrator's own token + proof for method + htu; returns the
	// verified person and their administrator membership in tenant.
	admin := func(w http.ResponseWriter, r *http.Request, tenant, token, proof, method, path string) (*kascap.User, string, bool) {
		if clientID(r) != AdminClient || ca == nil {
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "ACCESS_DENIED"})
			return nil, "", false
		}
		if !uuidRe.MatchString(tenant) || token == "" || len(token) > 8192 || proof == "" || len(proof) > 4096 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
			return nil, "", false
		}
		u, err := ca.VerifyDeviceAdmin(r.Context(), token, proof, method, path)
		if err != nil {
			log.Warn("device admin refused: administrator proof", "tenant", tenant, "error", err.Error())
			writeJSON(w, http.StatusUnauthorized, map[string]string{"reason": "AUTH_REQUIRED"})
			return nil, "", false
		}
		mem, err := d.Admin(r.Context(), idpIssuer, u.Subject, tenant)
		if !decisionOK(w, log, tenant, err) {
			return nil, "", false
		}
		if mem == "" {
			log.Warn("device admin refused: not an administrator of the tenant", "tenant", tenant, "subject", u.Subject)
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "ACCESS_DENIED"})
			return nil, "", false
		}
		if err := ca.Commit(u); err != nil {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"reason": "AUTH_REQUIRED"})
			return nil, "", false
		}
		return u, mem, true
	}
	mux.HandleFunc("POST /v1/admin/devices/{tenant}/{device}/state/{state}", func(w http.ResponseWriter, r *http.Request) {
		tenant, device, state := r.PathValue("tenant"), r.PathValue("device"), r.PathValue("state")
		var in struct {
			AccessToken string `json:"access_token"`
			DPoP        string `json:"dpop"`
		}
		if err := decode(r, &in); err != nil || !uuidRe.MatchString(device) || !slices.Contains(deviceStates, state) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
			return
		}
		// The proof must name exactly this tenant, device and target state.
		u, mem, ok := admin(w, r, tenant, in.AccessToken, in.DPoP, http.MethodPost, kascap.AdminDevicesPath+"/"+tenant+"/"+device+"/state/"+state)
		if !ok {
			return
		}
		res, err := d.SetDevice(r.Context(), tenant, device, state, mem)
		switch {
		case errors.Is(err, db.ErrSelfApproval):
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "ACCESS_DENIED"})
			return
		case errors.Is(err, db.ErrNotFound):
			writeJSON(w, http.StatusNotFound, map[string]string{"reason": "NOT_FOUND"})
			return
		case err != nil:
			log.Error("device state change failed", "error", err.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "DEPENDENCY_UNAVAILABLE"})
			return
		}
		// Audit record of the approver (bbkasdecide has no audit sink: structured log line).
		log.Info("audit", "action", "device."+state, "tenant", tenant, "device", device, "result", res,
			"actor_subject", u.Subject, "actor_membership", mem, "actor_cnf_jkt", u.JKT)
		writeJSON(w, http.StatusOK, map[string]string{"result": res})
	})
	mux.HandleFunc("GET /v1/admin/devices/{tenant}", func(w http.ResponseWriter, r *http.Request) {
		scheme, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
		if !strings.EqualFold(scheme, "DPoP") || len(r.Header.Values("DPoP")) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"reason": "AUTH_REQUIRED"})
			return
		}
		tenant := r.PathValue("tenant")
		after, limit := r.URL.Query().Get("after"), 100
		if v := r.URL.Query().Get("limit"); v != "" {
			n, err := strconv.Atoi(v)
			if err != nil || n < 1 || n > db.MaxDevicePage {
				writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
				return
			}
			limit = n
		}
		if after != "" && !uuidRe.MatchString(after) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
			return
		}
		u, _, ok := admin(w, r, tenant, tok, r.Header.Get("DPoP"), http.MethodGet, kascap.AdminDevicesPath+"/"+tenant)
		if !ok {
			return
		}
		list, err := d.ListDevices(r.Context(), tenant, after, limit)
		if !decisionOK(w, log, tenant, err) {
			return
		}
		next := ""
		if len(list) == limit {
			next = list[len(list)-1].ID
		}
		if list == nil {
			list = []db.DeviceInfo{}
		}
		log.Info("audit", "action", "device.list", "tenant", tenant, "actor_subject", u.Subject, "count", len(list))
		writeJSON(w, http.StatusOK, map[string]any{"devices": list, "next_after": next})
	})
}

// PublicHandler serves only the capability issuer's discovery document and JWKS.
func PublicHandler(ca *kascap.Authority) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET "+kascap.DiscoveryPath, ca.DiscoveryHandler)
	mux.HandleFunc("GET "+kascap.JWKSPath, ca.JWKSHandler)
	return mux
}

// ServerTLS requires a client certificate chained to the dev CA, TLS 1.3 only.
func ServerTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	pem, err := os.ReadFile(caFile)
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("CA file has no certificates")
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, ClientCAs: pool, ClientAuth: tls.RequireAndVerifyClientCert, MinVersion: tls.VersionTLS13}, nil
}

func serve(ctx context.Context, log *slog.Logger) error {
	e, err := need("BBKD_LISTEN", "BBKD_TLS_CERT", "BBKD_TLS_KEY", "BBKD_CA", "BBKD_APP_DSN", "BBKD_LEDGER_DSN", "BBKD_LEDGER_STATE_KEY", "BBKD_SCOPE_KEY",
		"BBKD_PUBLIC_LISTEN", "BBKD_IDP_ISSUER", "BBKD_IDP_JWKS", "BBKD_IDP_AUDIENCE", "BBKD_IDP_CLIENTS", "BBKD_GATEWAY_URL", "BBKD_CAP_ISSUER", "BBKD_KAS_AUDIENCE")
	if err != nil {
		return err
	}
	sk, err := hexKey("BBKD_SCOPE_KEY", e["BBKD_SCOPE_KEY"])
	if err != nil {
		return err
	}
	// The ledger STATE key verifies the online revocation authority's answers at
	// every key-release decision (revocation-recovery.md): without it every
	// decision fails closed. It is not the receipt key the main database holds.
	lsk, err := hexKey("BBKD_LEDGER_STATE_KEY", e["BBKD_LEDGER_STATE_KEY"])
	if err != nil {
		return err
	}
	app, err := db.NewPool(ctx, e["BBKD_APP_DSN"])
	if err != nil {
		return err
	}
	defer app.Close()
	lp, err := pgxpool.New(ctx, e["BBKD_LEDGER_DSN"])
	if err != nil {
		return err
	}
	defer lp.Close()
	tc, err := ServerTLS(e["BBKD_TLS_CERT"], e["BBKD_TLS_KEY"], e["BBKD_CA"])
	if err != nil {
		return err
	}
	// ROLLBACK anchor (ADR-0010): checked on every decision. The decision
	// process holds no ledger MAC key, so the chain is verified by hash links
	// ending in a signed checkpoint (checkpoint.HashChain).
	an, noAnchor, err := readerAnchor(ctx, log, checkpoint.HashChain{Pool: lp})
	if err != nil {
		return err
	}
	ca, err := newAuthority(ctx, e)
	if err != nil {
		return err
	}
	opt, err := deviceBinding(os.Getenv("BBKD_DEVICE_BINDING"), deployEnv(os.Getenv("BBKD_ENV")))
	if err != nil {
		return err
	}
	if opt.DeviceBindingDisabled {
		log.Warn("DEVICE BINDING DISABLED (dev only): capabilities are minted without an approved device")
	}
	lc := decisionLifecycle(sk, app, ledger.Store{Pool: lp, StateKey: lsk}, an, noAnchor)
	mux := http.NewServeMux()
	mux.Handle("/", HandlerWith(dbDecider{lc: lc}, ca, e["BBKD_IDP_ISSUER"], log, opt))
	mux.Handle("GET /v1/readyz", Readyz(anchorStatus(an))) // any verified client (mTLS), no hashes
	srv := &http.Server{Addr: e["BBKD_LISTEN"], Handler: mux, TLSConfig: tc,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10}
	pc := tc.Clone()
	pc.ClientAuth, pc.ClientCAs = tls.NoClientCert, nil
	pub := &http.Server{Addr: e["BBKD_PUBLIC_LISTEN"], Handler: PublicHandler(ca), TLSConfig: pc,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
		_ = pub.Shutdown(sctx)
	}()
	errc := make(chan error, 2)
	for _, s := range []*http.Server{srv, pub} {
		go func() { errc <- s.ListenAndServeTLS("", "") }()
	}
	log.Info("bbkasdecide listening (mTLS) + capability issuer discovery/JWKS (public TLS)", "addr", srv.Addr, "public", pub.Addr, "issuer", e["BBKD_CAP_ISSUER"])
	if err := <-errc; err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

// capTTLSeconds is the capability lifetime (same as the former gateway KAS token).
const capTTLSeconds = 60

// parseClients parses the comma-separated azp allow-list. Entries are trimmed; an empty
// entry ("a,,b", a trailing comma) is refused, so a token without azp can never match.
func parseClients(s string) ([]string, error) {
	var out []string
	for _, c := range strings.Split(s, ",") {
		c = strings.TrimSpace(c)
		if c == "" {
			return nil, errors.New("BBKD_IDP_CLIENTS: empty entry")
		}
		out = append(out, c)
	}
	return out, nil
}

// newAuthority builds the capability authority. The IdP JWKS is fetched over TLS that
// trusts only BBKD_CA, independently of the gateway.
func newAuthority(ctx context.Context, e map[string]string) (*kascap.Authority, error) {
	pem, err := os.ReadFile(e["BBKD_CA"])
	if err != nil {
		return nil, err
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, errors.New("CA file has no certificates")
	}
	clients, err := parseClients(e["BBKD_IDP_CLIENTS"])
	if err != nil {
		return nil, err
	}
	// Optional SEPARATE allow-list for device administration only (the web
	// console relayed by control: azp bb-portal, aud bb-control). Never used for
	// capability requests.
	var adminClients []string
	if v := os.Getenv("BBKD_ADMIN_IDP_CLIENTS"); v != "" {
		if adminClients, err = parseClients(v); err != nil {
			return nil, err
		}
	}
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	cache := jwk.NewCache(ctx)
	if err := cache.Register(e["BBKD_IDP_JWKS"], jwk.WithMinRefreshInterval(5*time.Minute), jwk.WithHTTPClient(hc)); err != nil {
		return nil, err
	}
	return kascap.New(kascap.Config{
		IdPIssuer: e["BBKD_IDP_ISSUER"], IdPAudience: e["BBKD_IDP_AUDIENCE"], Clients: clients,
		AdminClients: adminClients, AdminAudience: os.Getenv("BBKD_ADMIN_IDP_AUDIENCE"),
		IdPKeys:    func(ctx context.Context) (jwk.Set, error) { return cache.Get(ctx, e["BBKD_IDP_JWKS"]) },
		GatewayURL: e["BBKD_GATEWAY_URL"], Issuer: e["BBKD_CAP_ISSUER"], Audience: e["BBKD_KAS_AUDIENCE"],
		TTL: capTTLSeconds * time.Second, ProofMaxAge: 60 * time.Second, Skew: 5 * time.Second,
	})
}

// deployEnv reads BBKD_ENV (OPS-C2): exactly "dev" or "test" names a non-production
// environment; every other value (unset, "prod", "production", typos) is production ("prod").
func deployEnv(v string) string {
	if v == "dev" || v == "test" {
		return v
	}
	return "prod"
}

// deviceBinding parses BBKD_DEVICE_BINDING: "required" or the explicit dev-only opt-out,
// which is accepted only when env is exactly dev or test. Anything else (including unset)
// refuses to start.
func deviceBinding(v, env string) (Options, error) {
	switch v {
	case "required":
		return Options{}, nil
	case "disabled-dev-only":
		if env == "dev" || env == "test" {
			return Options{DeviceBindingDisabled: true}, nil
		}
		return Options{}, errors.New("BBKD_DEVICE_BINDING=disabled-dev-only is refused unless BBKD_ENV is exactly dev or test")
	}
	return Options{}, errors.New("BBKD_DEVICE_BINDING must be required or disabled-dev-only")
}

// reconcileLoop runs db.Reconciler every BBKD_RECONCILE_EVERY seconds. When it stops
// (or the ledger is unreachable), decisions fail closed after authz_state.max_staleness.
func reconcileLoop(ctx context.Context, log *slog.Logger) error {
	e, err := need("BBKD_OWNER_DSN", "BBKD_LEDGER_DSN", "BBKD_LEDGER_KEY", "BBKD_LEDGER_ID", "BBKD_SCOPE_KEY", "BBKD_RECONCILE_EVERY")
	if err != nil {
		return err
	}
	sk, err := hexKey("BBKD_SCOPE_KEY", e["BBKD_SCOPE_KEY"])
	if err != nil {
		return err
	}
	lk, err := hexKey("BBKD_LEDGER_KEY", e["BBKD_LEDGER_KEY"])
	if err != nil {
		return err
	}
	every, err := strconv.Atoi(e["BBKD_RECONCILE_EVERY"])
	if err != nil || every < 1 || every > 1800 {
		return errors.New("BBKD_RECONCILE_EVERY must be 1..1800 seconds")
	}
	owner, err := pgxpool.New(ctx, e["BBKD_OWNER_DSN"])
	if err != nil {
		return err
	}
	defer owner.Close()
	lp, err := pgxpool.New(ctx, e["BBKD_LEDGER_DSN"])
	if err != nil {
		return err
	}
	defer lp.Close()
	st := ledger.Store{Pool: lp, Key: lk}
	an, noAnchor, err := writerAnchor(ctx, log, st)
	if err != nil {
		return err
	}
	rec := anchoredReconciler(owner, sk, st, e["BBKD_LEDGER_ID"], an, noAnchor)
	t := time.NewTicker(time.Duration(every) * time.Second)
	defer t.Stop()
	for {
		rep, err := rec.Run(ctx)
		if err != nil {
			log.Error("reconcile failed; decisions will fail closed", "error", err.Error())
		} else {
			log.Info("reconciled", "from", rep.FromSeq, "to", rep.ToSeq, "applied", rep.Applied, "conflicts", len(rep.Conflicts))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}
