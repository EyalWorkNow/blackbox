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
//	POST /v1/admin/grants/create mTLS client "bb-ent-admin" only
//	     {"tenant","asset","membership","actions"} -> {"grant"} via db.Lifecycle.CreateGrant (ledger grant.create)
//	POST /v1/admin/grants/revoke mTLS client "bb-ent-admin" only
//	     {"tenant","grant"} -> {"result":"change"|"noop"} via db.Lifecycle.RevokeGrant (ledgered)
//	GET  /v1/healthz             any verified client
//
// A second, PUBLIC TLS listener (no client certificate) serves only the capability issuer's
// OIDC discovery document and JWKS, which upstream KAS needs to verify capabilities.
//
//	bbkasdecide serve            (env BBKD_*: see serveConfig)
//	bbkasdecide reconcile        reconciler loop (owner pool), see reconcileLoop
//	bbkasdecide bootstrap        dev-only database bootstrap, see devbootstrap.go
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

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/kascap"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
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
		fmt.Fprintln(os.Stderr, "usage: bbkasdecide serve|reconcile|bootstrap")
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
	default:
		err = fmt.Errorf("unknown command %q", os.Args[1])
	}
	if err != nil && !errors.Is(err, context.Canceled) {
		log.Error("bbkasdecide failed", "cmd", os.Args[1], "error", err.Error())
		os.Exit(2)
	}
}

func need(keys ...string) (map[string]string, error) {
	m := map[string]string{}
	for _, k := range keys {
		v := os.Getenv(k)
		if v == "" {
			return nil, fmt.Errorf("missing required configuration %s", k)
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
	Classification(ctx context.Context, tenant, asset string) (string, error)
	Revoke(ctx context.Context, tenant, grant string) (string, error)
	CreateGrant(ctx context.Context, tenant, asset, membership string, actions []string) (string, error)
}

type dbDecider struct {
	lc db.Lifecycle
}

// Allowed looks up (read-only) the membership of (issuer, subject) in tenant and asks bb.access_allowed.
func (d dbDecider) Allowed(ctx context.Context, issuer, subject, tenant, asset, action string) (bool, error) {
	var mem string
	err := d.lc.Sc.InTenant(ctx, d.lc.Pool, tenant, func(tx pgx.Tx) error {
		err := tx.QueryRow(ctx, `SELECT m.id::text FROM bb.memberships m WHERE m.tenant_id = $1 AND m.subject_id = bb.lookup_subject($2, $3)`,
			tenant, issuer, subject).Scan(&mem)
		if errors.Is(err, pgx.ErrNoRows) {
			return nil
		}
		return err
	})
	if err != nil || mem == "" {
		return false, err
	}
	return d.lc.AccessAllowedAs(ctx, tenant, issuer, subject, asset, mem, action) // the grant digest binds the token's identity
}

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

// CreateGrant creates an asset grant through the revocation ledger (DATA-05 grant.create).
func (d dbDecider) CreateGrant(ctx context.Context, tenant, asset, membership string, actions []string) (string, error) {
	return d.lc.CreateGrant(ctx, tenant, db.GrantSpec{Asset: asset, Membership: membership, Actions: actions})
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

// Handler is the complete mTLS HTTP surface. ca may be nil (capability endpoints then refuse).
func Handler(d Decider, ca *kascap.Authority, idpIssuer string, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	capability(mux, d, ca, idpIssuer, log)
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
		switch {
		case errors.Is(err, db.ErrAuthzPending):
			log.Warn("decision pending: authorization state not reconciled", "tenant", c.Tenant)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "AUTHZ_PENDING"})
		case err != nil:
			log.Error("decision failed", "error", err.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "DEPENDENCY_UNAVAILABLE"})
		default:
			log.Info("recheck", "tenant", c.Tenant, "asset", c.Asset, "allow", ok)
			writeJSON(w, http.StatusOK, map[string]bool{"allow": ok})
		}
	})
	mux.HandleFunc("POST /v1/admin/grants/create", func(w http.ResponseWriter, r *http.Request) {
		if clientID(r) != AdminClient {
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "ACCESS_DENIED"})
			return
		}
		var in struct {
			Tenant, Asset, Membership string
			Actions                   []string
		}
		if err := decode(r, &in); err != nil || !uuidRe.MatchString(in.Tenant) || !uuidRe.MatchString(in.Asset) ||
			!uuidRe.MatchString(in.Membership) || !validActions(in.Actions) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
			return
		}
		id, err := d.CreateGrant(r.Context(), in.Tenant, in.Asset, in.Membership, in.Actions)
		if err != nil {
			log.Error("grant create failed", "error", err.Error())
			writeJSON(w, http.StatusConflict, map[string]string{"reason": "REFUSED"})
			return
		}
		log.Info("grant created via ledger", "tenant", in.Tenant, "asset", in.Asset, "grant", id)
		writeJSON(w, http.StatusOK, map[string]string{"grant": id})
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

// validActions: 1..5 distinct grant actions (the bb.grants CHECK set).
func validActions(a []string) bool {
	if len(a) == 0 || len(a) > 5 {
		return false
	}
	seen := map[string]bool{}
	for _, x := range a {
		if seen[x] || !slices.Contains([]string{"metadata", "view", "download", "share", "write"}, x) {
			return false
		}
		seen[x] = true
	}
	return true
}

// capability registers the ADR-0011 endpoints. Both require the gateway's mTLS identity AND
// an end-user proof that this process verifies itself; neither trusts any identity claim
// made by the gateway.
func capability(mux *http.ServeMux, d Decider, ca *kascap.Authority, idpIssuer string, log *slog.Logger) {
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
		allowed, err := d.Allowed(r.Context(), idpIssuer, u.Subject, v.Tenant, v.Asset, "view")
		switch {
		case errors.Is(err, db.ErrAuthzPending):
			log.Warn("capability pending: authorization state not reconciled", "tenant", v.Tenant)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "AUTHZ_PENDING"})
			return
		case err != nil:
			log.Error("capability decision failed", "error", err.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "DEPENDENCY_UNAVAILABLE"})
			return
		case !allowed:
			log.Info("capability denied", "tenant", v.Tenant, "asset", v.Asset, "subject", u.Subject)
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "ACCESS_DENIED"})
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
	noAnchor, err := anchorDisabled()
	if err != nil {
		return err
	}
	ca, err := newAuthority(ctx, e)
	if err != nil {
		return err
	}
	lc := db.Lifecycle{Sc: db.Scoper{Key: sk, TTL: 30 * time.Second}, Pool: app, Ledger: ledger.Store{Pool: lp, StateKey: lsk}, DisableAnchor: noAnchor}
	srv := &http.Server{Addr: e["BBKD_LISTEN"], Handler: Handler(dbDecider{lc: lc}, ca, e["BBKD_IDP_ISSUER"], log), TLSConfig: tc,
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
	hc := &http.Client{Timeout: 10 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	cache := jwk.NewCache(ctx)
	if err := cache.Register(e["BBKD_IDP_JWKS"], jwk.WithMinRefreshInterval(5*time.Minute), jwk.WithHTTPClient(hc)); err != nil {
		return nil, err
	}
	return kascap.New(kascap.Config{
		IdPIssuer: e["BBKD_IDP_ISSUER"], IdPAudience: e["BBKD_IDP_AUDIENCE"], Clients: clients,
		IdPKeys:    func(ctx context.Context) (jwk.Set, error) { return cache.Get(ctx, e["BBKD_IDP_JWKS"]) },
		GatewayURL: e["BBKD_GATEWAY_URL"], Issuer: e["BBKD_CAP_ISSUER"], Audience: e["BBKD_KAS_AUDIENCE"],
		TTL: capTTLSeconds * time.Second, ProofMaxAge: 60 * time.Second, Skew: 5 * time.Second,
	})
}

// anchorDisabled: the ROLLBACK anchor (WORM + KMS checkpoints, ADR-0010) is
// not wired into this dev tool yet, so it refuses to run unless the operator
// states explicitly that joint DB+ledger rollback detection is off.
func anchorDisabled() (bool, error) {
	if os.Getenv("BBKD_ROLLBACK_ANCHOR") != "disabled-dev-only" {
		return false, errors.New("BBKD_ROLLBACK_ANCHOR=disabled-dev-only required: rollback anchor wiring not implemented in bbkasdecide (joint DB+ledger rollback is NOT detected)")
	}
	return true, nil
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
	noAnchor, err := anchorDisabled()
	if err != nil {
		return err
	}
	rec := db.Reconciler{Owner: owner, Sc: db.Scoper{Key: sk, TTL: 30 * time.Second}, Ledger: ledger.Store{Pool: lp, Key: lk}, LedgerID: e["BBKD_LEDGER_ID"], DisableAnchor: noAnchor}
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
