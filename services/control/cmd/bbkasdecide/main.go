// Command bbkasdecide is the control-plane key-release decision endpoint for the
// BLACKBOX KAS gateway (workstream B, ADR-0006 rev 2). DEV SLICE: it exists so the
// gateway never holds database credentials. It is deliberately minimal:
//
//	POST /v1/kas/decision        mTLS client "bb-ent-gateway" only
//	     {"issuer","subject","tenant","asset","action"} -> {"allow":bool}
//	     503 {"reason":"AUTHZ_PENDING"} when bb.access_allowed fails closed (BB503)
//	POST /v1/admin/grants/revoke mTLS client "bb-ent-admin" only
//	     {"tenant","grant"} -> {"result":"change"|"noop"} via db.Lifecycle.RevokeGrant (ledgered)
//	GET  /v1/healthz             any verified client
//
//	bbkasdecide serve            (env BBKD_*: see serveConfig)
//	bbkasdecide reconcile        reconciler loop (owner pool), see reconcileLoop
//	bbkasdecide bootstrap        dev-only database bootstrap, see devbootstrap.go
//
// The decision is exactly db.Lifecycle.AccessAllowed (bb.access_allowed): it fails
// closed unless the database is reconciled with the revocation ledger. The tenant
// scope comes from the container policy the gateway verified; the membership is
// resolved from (issuer, subject) INSIDE that tenant, so a subject without a
// membership in the policy's tenant is denied (shared contract v1 §2).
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
	"syscall"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

const (
	// GatewayClient and AdminClient are the only accepted mTLS client identities (CN + DNS SAN).
	GatewayClient = "bb-ent-gateway"
	AdminClient   = "bb-ent-admin"
	maxBody       = 4096
)

var (
	uuidRe   = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	actionRe = regexp.MustCompile(`^(metadata|view|download)$`)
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
	Revoke(ctx context.Context, tenant, grant string) (string, error)
}

type dbDecider struct {
	lc db.Lifecycle
}

// Allowed resolves the membership of (issuer, subject) in tenant and asks bb.access_allowed.
func (d dbDecider) Allowed(ctx context.Context, issuer, subject, tenant, asset, action string) (bool, error) {
	var mem string
	err := d.lc.Sc.InTenant(ctx, d.lc.Pool, tenant, func(tx pgx.Tx) error {
		var sid string
		if err := tx.QueryRow(ctx, `SELECT bb.resolve_subject($1, $2)::text`, issuer, subject).Scan(&sid); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `SELECT id::text FROM bb.memberships WHERE tenant_id = $1 AND subject_id = $2`, tenant, sid).Scan(&mem)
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

// Handler is the complete HTTP surface.
func Handler(d Decider, log *slog.Logger) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/healthz", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("POST /v1/kas/decision", func(w http.ResponseWriter, r *http.Request) {
		if clientID(r) != GatewayClient {
			writeJSON(w, http.StatusForbidden, map[string]string{"reason": "ACCESS_DENIED"})
			return
		}
		var in struct{ Issuer, Subject, Tenant, Asset, Action string }
		if err := decode(r, &in); err != nil || in.Issuer == "" || len(in.Issuer) > 512 || in.Subject == "" || len(in.Subject) > 512 ||
			!uuidRe.MatchString(in.Tenant) || !uuidRe.MatchString(in.Asset) || !actionRe.MatchString(in.Action) {
			writeJSON(w, http.StatusBadRequest, map[string]string{"reason": "INVALID_REQUEST"})
			return
		}
		ok, err := d.Allowed(r.Context(), in.Issuer, in.Subject, in.Tenant, in.Asset, in.Action)
		switch {
		case errors.Is(err, db.ErrAuthzPending):
			log.Warn("decision pending: authorization state not reconciled", "tenant", in.Tenant)
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "AUTHZ_PENDING"})
		case err != nil:
			log.Error("decision failed", "error", err.Error())
			writeJSON(w, http.StatusServiceUnavailable, map[string]string{"reason": "DEPENDENCY_UNAVAILABLE"})
		default:
			log.Info("decision", "tenant", in.Tenant, "asset", in.Asset, "allow", ok)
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
	e, err := need("BBKD_LISTEN", "BBKD_TLS_CERT", "BBKD_TLS_KEY", "BBKD_CA", "BBKD_APP_DSN", "BBKD_LEDGER_DSN", "BBKD_LEDGER_STATE_KEY", "BBKD_SCOPE_KEY")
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
	lc := db.Lifecycle{Sc: db.Scoper{Key: sk, TTL: 30 * time.Second}, Pool: app, Ledger: ledger.Store{Pool: lp, StateKey: lsk}, DisableAnchor: noAnchor}
	srv := &http.Server{Addr: e["BBKD_LISTEN"], Handler: Handler(dbDecider{lc: lc}, log), TLSConfig: tc,
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 10 * time.Second, WriteTimeout: 15 * time.Second, MaxHeaderBytes: 16 << 10}
	go func() {
		<-ctx.Done()
		sctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sctx)
	}()
	log.Info("bbkasdecide listening (mTLS)", "addr", srv.Addr)
	if err := srv.ListenAndServeTLS("", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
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
