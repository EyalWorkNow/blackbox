package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/EyalWorkNow/blackbox/services/control/internal/anchorwire"
	"github.com/EyalWorkNow/blackbox/services/control/internal/storage"
	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"log/slog"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/config"
	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/kascap"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
	"github.com/jackc/pgx/v5/pgxpool"
)

func readKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) < 32 {
		return nil, errors.New("key must be >= 32 bytes, hex encoded")
	}
	return k, nil
}

func envGetter(lookup func(string) (string, bool)) func(string) (string, error) {
	return func(k string) (string, error) {
		v, ok := lookup(k)
		if !ok || strings.TrimSpace(v) == "" {
			return "", fmt.Errorf("%s is required", k)
		}
		return strings.TrimSpace(v), nil
	}
}

// oidcClient returns the HTTP client for OIDC discovery and JWKS: nil (the
// verifier's default, system roots) without a CA file; otherwise a client that
// trusts ONLY the CA certificates in caFile (TLS 1.2+).
func oidcClient(caFile string) (*http.Client, error) {
	if caFile == "" {
		return nil, nil
	}
	b, err := os.ReadFile(caFile)
	if err != nil {
		return nil, fmt.Errorf("BLACKBOX_OIDC_CA_FILE: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(b) {
		return nil, errors.New("BLACKBOX_OIDC_CA_FILE: no PEM certificate")
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
	return &http.Client{Timeout: 10 * time.Second, Transport: tr}, nil
}

// subKey derives a purpose-specific key so one secret never serves two uses.
func subKey(k []byte, purpose string) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte("bb-subkey-v1\x00" + purpose))
	return m.Sum(nil)
}

func dataPool(ctx context.Context, cfg config.Config, log *slog.Logger) (*pool.Service, func(), error) {
	d := cfg.DataPool
	key, err := readKey(d.ScopeKeyFile)
	if err != nil {
		return nil, nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	hc, err := oidcClient(d.OIDCCAFile)
	if err != nil {
		return nil, nil, err
	}
	v, err := auth.NewVerifier(cctx, auth.Config{Issuer: d.OIDCIssuer, Audience: d.OIDCAudience, AllowedAZP: d.AllowedAZP, HTTPClient: hc})
	if err != nil {
		return nil, nil, err
	}
	p, err := db.NewPool(ctx, d.PGDSN)
	if err != nil {
		return nil, nil, err
	}
	if err := p.Ping(cctx); err != nil {
		p.Close()
		return nil, nil, fmt.Errorf("database: %w", err)
	}
	lp, err := pgxpool.New(ctx, d.LedgerDSN)
	if err != nil {
		p.Close()
		return nil, nil, err
	}
	if err := lp.Ping(cctx); err != nil {
		p.Close()
		lp.Close()
		return nil, nil, fmt.Errorf("ledger: %w", err)
	}
	sk, err := readKey(d.LedgerStateKeyFile)
	if err != nil {
		p.Close()
		lp.Close()
		return nil, nil, fmt.Errorf("ledger state key: %w", err)
	}
	sc := db.Scoper{Key: key, TTL: 30 * time.Second}
	su := auth.StepUp{AMR: d.StepUpAMR, ACR: d.StepUpACR, MaxAge: d.StepUpMaxAge}
	if err := su.Valid(); err != nil {
		p.Close()
		lp.Close()
		return nil, nil, err
	}
	// ROLLBACK anchor (ADR-0010) for the Data Pool decisions that consult the
	// Lifecycle (see readerAnchor). Mandatory unless BLACKBOX_ENV=dev|test opts out.
	an, off, err := readerAnchor(ctx, os.LookupEnv, log, checkpoint.HashChain{Pool: lp})
	if err != nil {
		p.Close()
		lp.Close()
		return nil, nil, err
	}
	var sup *pool.SupervisorAccess
	closeSup := func() {
		if sup != nil && sup.Kill != nil {
			sup.Kill.Close()
		}
		if sup != nil && sup.Audit != nil {
			sup.Audit.Close()
		}
	}
	if d.SupKillDSN != "" || d.SupAuditDSN != "" {
		sup = &pool.SupervisorAccess{}
		for _, x := range []struct {
			dsn, kind string
			dst       **pgxpool.Pool
		}{{d.SupKillDSN, "kill", &sup.Kill}, {d.SupAuditDSN, "audit", &sup.Audit}} {
			if x.dsn == "" {
				continue
			}
			sp, err := pgxpool.New(ctx, x.dsn)
			if err == nil {
				*x.dst = sp
				// Refuse a role with more power than its one tenant-bound function.
				err = pool.CheckSupervisorRole(cctx, sp, x.kind)
			}
			if err != nil {
				closeSup()
				p.Close()
				lp.Close()
				return nil, nil, fmt.Errorf("supervisor %s role: %w", x.kind, err)
			}
		}
	}
	var dp *pool.DPoP
	if d.DPoPRequired {
		dp = &pool.DPoP{PublicURL: d.PublicURL, Replay: kascap.NewReplay(), MaxAge: 60 * time.Second, Skew: 5 * time.Second}
	}
	var up *pool.UploadConfig
	if d.ObjectStoreBucket != "" {
		id, secret, err := anchorwire.ReadCredentials(d.ObjectStoreCredentialsFile)
		if err != nil {
			closeSup()
			p.Close()
			lp.Close()
			return nil, nil, fmt.Errorf("BLACKBOX_OBJECT_STORE_CREDENTIALS_FILE: %w", err)
		}
		region := d.ObjectStoreRegion
		if region == "" {
			region = "us-east-1"
		}
		o := s3.Options{Region: region, Credentials: credentials.NewStaticCredentialsProvider(id, secret, "")}
		if d.ObjectStoreEndpoint != "" {
			o.BaseEndpoint, o.UsePathStyle = aws.String(d.ObjectStoreEndpoint), true
		}
		up = &pool.UploadConfig{Objects: storage.Objects{Client: s3.New(o), Bucket: d.ObjectStoreBucket}, MaxBytes: d.UploadMaxBytes, KASURLs: d.TDFKASURLs,
			Clients: d.UploadClients, TempDir: d.UploadTempDir}
		if up.TempDir, err = pool.PrepareTempDir(d.UploadTempDir); err != nil {
			return nil, nil, err
		}
	}
	var devAdmin *pool.DeviceAdmin
	if d.DeviceAdminURL != "" {
		if devAdmin, err = deviceAdminClient(d); err != nil {
			return nil, nil, err
		}
	}
	return &pool.Service{DeviceAdmin: devAdmin, Uploads: up, Sup: sup, DPoP: dp, DB: p, Scoper: sc, Verifier: v, CursorKey: subKey(key, "cursor"), AccountKey: subKey(key, "account-code"), Log: log, StepUp: su, ActionStepUp: auth.StepUp{AMR: d.StepUpAMR, ACR: d.StepUpACR, MaxAge: d.ActionStepUpMaxAge}, TrustedProxies: d.TrustedProxies,
			Life: db.Lifecycle{Sc: sc, Pool: p, Ledger: ledger.Store{Pool: lp, StateKey: sk}, Anchor: an, DisableAnchor: off}},
		func() {
			p.Close()
			lp.Close()
			closeSup()
			if up != nil && d.UploadTempDir == "" {
				_ = os.RemoveAll(up.TempDir) // the private default spool dir of this process
			}
		}, nil
}

// migrate: `control migrate` applies migrations as the owner, refreshes the
// runtime role's grants and installs the scope and ledger keys. Operator command, not served.
func migrate(ctx context.Context, lookup func(string) (string, bool)) error {
	get := envGetter(lookup)
	dsn, err1 := get("BLACKBOX_PG_OWNER_DSN")
	role, err2 := get("BLACKBOX_APP_ROLE")
	kf, err3 := get("BLACKBOX_SCOPE_KEY_FILE")
	lkf, err4 := get("BLACKBOX_LEDGER_KEY_FILE")
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return err
	}
	key, err := readKey(kf)
	if err != nil {
		return err
	}
	lkey, err := readKey(lkf)
	if err != nil {
		return err
	}
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	// The schema owner must be bound by RLS like everyone else (FORCE RLS is
	// what confines the SECURITY DEFINER functions, e.g. the self-scoped
	// pool.redeem_invitation): a superuser or BYPASSRLS owner is refused.
	var super, bypass bool
	if err := c.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = current_user`).Scan(&super, &bypass); err != nil {
		return err
	}
	if super || bypass {
		return errors.New("migrate: the schema owner must be NOSUPERUSER NOBYPASSRLS")
	}
	if err := db.Migrate(ctx, c); err != nil {
		return err
	}
	if err := db.GrantApp(ctx, c, role); err != nil {
		return err
	}
	if err := db.SetLedgerKey(ctx, c, lkey); err != nil {
		return err
	}
	return db.SetScopeKey(ctx, c, key)
}

// memberCreate: `control member-create` creates one membership through the
// revocation ledger (DATA-06), bound to the person (issuer, subject). Operator
// command standing in for IAM provisioning (infra/dev/datapool/provision.sh).
func memberCreate(ctx context.Context, lookup func(string) (string, bool)) (string, error) {
	get := envGetter(lookup)
	dsn, err1 := get("BLACKBOX_PG_OWNER_DSN")
	kf, err2 := get("BLACKBOX_SCOPE_KEY_FILE")
	ldsn, err3 := get("BLACKBOX_LEDGER_DSN")
	tenant, err4 := get("BLACKBOX_TENANT_ID")
	iss, err5 := get("BLACKBOX_MEMBER_ISSUER")
	sub, err6 := get("BLACKBOX_MEMBER_SUBJECT")
	role, err7 := get("BLACKBOX_MEMBER_ROLE")
	if err := errors.Join(err1, err2, err3, err4, err5, err6, err7); err != nil {
		return "", err
	}
	name, _ := lookup("BLACKBOX_MEMBER_DISPLAY_NAME")
	key, err := readKey(kf)
	if err != nil {
		return "", err
	}
	p, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return "", err
	}
	defer p.Close()
	lp, err := pgxpool.New(ctx, ldsn)
	if err != nil {
		return "", err
	}
	defer lp.Close()
	l := db.Lifecycle{Sc: db.Scoper{Key: key, TTL: 30 * time.Second}, Pool: p, Ledger: ledger.Store{Pool: lp}}
	return l.CreateMembership(ctx, tenant, db.MembershipSpec{Issuer: iss, Subject: sub, Role: role, DisplayName: name})
}

// ledgerInit: `control ledger-init` creates the revocation-ledger schema in its
// SEPARATE database as the ledger owner, installs the MAC key and lets the
// writer role append. Prints the ledger id (configure it as BLACKBOX_LEDGER_ID).
func ledgerInit(ctx context.Context, lookup func(string) (string, bool)) (string, error) {
	get := envGetter(lookup)
	dsn, err1 := get("BLACKBOX_LEDGER_OWNER_DSN")
	kf, err2 := get("BLACKBOX_LEDGER_KEY_FILE")
	writer, err3 := get("BLACKBOX_LEDGER_WRITER_ROLE")
	skf, err4 := get("BLACKBOX_LEDGER_STATE_KEY_FILE")
	if err := errors.Join(err1, err2, err3, err4); err != nil {
		return "", err
	}
	key, err := readKey(kf)
	if err != nil {
		return "", err
	}
	skey, err := readKey(skf)
	if err != nil {
		return "", err
	}
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return "", err
	}
	defer c.Close(ctx)
	if err := errors.Join(ledger.Init(ctx, c), ledger.SetKey(ctx, c, key), ledger.SetStateKey(ctx, c, skey), ledger.GrantWriter(ctx, c, writer)); err != nil {
		return "", err
	}
	var id string
	err = c.QueryRow(ctx, `SELECT ledger_id::text FROM ledger_meta WHERE id = 1`).Scan(&id)
	return id, err
}

// reconcileLoop: `control reconcile` is the DATA-04 reconciler worker (schema
// owner credentials, never the API process). It replays the ledger at startup
// and every BLACKBOX_RECONCILE_EVERY; while it does not run, every pool request
// and bb.access_allowed fail closed once max_staleness has passed.
func reconcileLoop(ctx context.Context, lookup func(string) (string, bool), log *slog.Logger) error {
	get := envGetter(lookup)
	dsn, err1 := get("BLACKBOX_PG_OWNER_DSN")
	kf, err2 := get("BLACKBOX_SCOPE_KEY_FILE")
	ldsn, err3 := get("BLACKBOX_LEDGER_READER_DSN")
	lkf, err4 := get("BLACKBOX_LEDGER_KEY_FILE")
	lid, err5 := get("BLACKBOX_LEDGER_ID")
	every, err6 := get("BLACKBOX_RECONCILE_EVERY")
	if err := errors.Join(err1, err2, err3, err4, err5, err6); err != nil {
		return err
	}
	d, err := time.ParseDuration(every)
	if err != nil || d < time.Second || d > 30*time.Minute {
		return errors.New("BLACKBOX_RECONCILE_EVERY must be a duration in [1s, 30m]")
	}
	key, err := readKey(kf)
	if err != nil {
		return err
	}
	lkey, err := readKey(lkf)
	if err != nil {
		return err
	}
	op, err := pgxpool.New(ctx, dsn)
	if err != nil {
		return err
	}
	defer op.Close()
	lp, err := pgxpool.New(ctx, ldsn)
	if err != nil {
		return err
	}
	defer lp.Close()
	// ROLLBACK anchor (ADR-0010): mandatory; this worker also runs the checkpoint writer.
	st := ledger.Store{Pool: lp, Key: lkey}
	an, off, err := writerAnchor(ctx, lookup, log, st)
	if err != nil {
		return err
	}
	rec := db.Reconciler{Owner: op, Sc: db.Scoper{Key: key, TTL: time.Minute}, Ledger: st, LedgerID: lid, Anchor: an, DisableAnchor: off}
	t := time.NewTicker(d)
	defer t.Stop()
	for {
		rep, err := rec.Run(ctx)
		if err != nil {
			log.Error("reconcile failed (authorization fails closed)", "err", err)
		} else {
			log.Info("reconciled", "from_seq", rep.FromSeq, "to_seq", rep.ToSeq, "applied", rep.Applied, "conflicts", len(rep.Conflicts))
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-t.C:
		}
	}
}

// AnchorStatus is the rollback-anchor health the readiness check consumes
// (ADR-0010). Status returns nil while a fresh, verified checkpoint covers the
// ledger head.
type AnchorStatus interface {
	Status(ctx context.Context) error
}

// poolChecks are the readiness checks of a data-pool server: both databases
// reachable and the authorization state reconciled with the ledger (the same
// pool.authz_ready() every request checks), plus the rollback anchor (the
// reader Anchor wired by #30, via checkpoint.Anchor.Status: no WORM or ledger
// access per probe). With no anchor (nil, i.e. the dev/test opt-out):
// informational "disabled-dev-only" in dev, a failing check everywhere else.
func poolChecks(svc *pool.Service, env config.Env, anchor AnchorStatus) []Check {
	ac := Check{Name: "rollback_anchor", Info: "disabled-dev-only"}
	switch {
	case anchor != nil:
		ac = Check{Name: "rollback_anchor", Run: anchor.Status}
	case env != config.EnvDev:
		ac = Check{Name: "rollback_anchor", Run: func(context.Context) error {
			return errors.New("rollback anchor not wired into control (ADR-0010)")
		}}
	}
	return []Check{
		{Name: "database", Run: svc.DB.Ping},
		{Name: "ledger", Run: svc.Life.Ledger.Pool.Ping},
		{Name: "authz_ready", Run: func(ctx context.Context) error {
			var ok bool
			if err := svc.DB.QueryRow(ctx, `SELECT pool.authz_ready()`).Scan(&ok); err != nil {
				return err
			}
			if !ok {
				return errors.New("authorization state not reconciled with the revocation ledger")
			}
			return nil
		}},
		ac,
	}
}

// lifecycleAnchor adapts the Data Pool's reader Anchor (nil when disabled).
func lifecycleAnchor(l db.Lifecycle) AnchorStatus {
	if l.Anchor == nil {
		return nil
	}
	return anchorProbe{l.Anchor}
}

type anchorProbe struct{ a *checkpoint.Anchor }

// Status uses Snapshot, not the passive Anchor.Status(): Snapshot starts the
// single-flight WORM refresh when one is due (bounded by Anchor.Timeout and the
// probe's own timeout), so an idle server (no decisions) stays ready while the
// WORM is healthy instead of aging past MaxAge, and turns not-ready when the
// WORM or the chain stops verifying. At most one WORM read per Refresh interval.
func (p anchorProbe) Status(ctx context.Context) error {
	if _, err := p.a.Snapshot(ctx); err != nil {
		return fmt.Errorf("rollback anchor not ready: %w", err)
	}
	return nil
}

// supGrant (operator): gives an existing NOSUPERUSER NOBYPASSRLS login role
// exactly one Supervisor role's privileges (supervisor.Grant: revoke all, then
// grant that role's functions). BLACKBOX_PG_OWNER_DSN, BLACKBOX_SUP_ROLE,
// BLACKBOX_SUP_ROLE_KIND (tenant_kill | tenant_audit | admin | auditor).
func supGrant(ctx context.Context, lookup func(string) (string, bool)) error {
	get := envGetter(lookup)
	dsn, err1 := get("BLACKBOX_PG_OWNER_DSN")
	role, err2 := get("BLACKBOX_SUP_ROLE")
	kind, err3 := get("BLACKBOX_SUP_ROLE_KIND")
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	k := supervisor.Role(kind)
	if k != supervisor.RoleTenantKill && k != supervisor.RoleTenantAudit && k != supervisor.RoleAdmin && k != supervisor.RoleAuditor {
		return errors.New("BLACKBOX_SUP_ROLE_KIND must be tenant_kill | tenant_audit | admin | auditor")
	}
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	return supervisor.Grant(ctx, c, k, role)
}

// deviceAdminClient: mTLS client of the device state relay (client cert
// bb-ent-admin), trusting only the configured CA.
func deviceAdminClient(d *config.DataPool) (*pool.DeviceAdmin, error) {
	ca, err := os.ReadFile(d.DeviceAdminCA)
	if err != nil {
		return nil, err
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		return nil, errors.New("BLACKBOX_DEVICE_ADMIN_CA_FILE: no certificate")
	}
	cert, err := tls.LoadX509KeyPair(d.DeviceAdminCert, d.DeviceAdminKey)
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}}
	return &pool.DeviceAdmin{URL: d.DeviceAdminURL, HTUBase: d.DeviceAdminHTUBase, Client: &http.Client{Timeout: 20 * time.Second, Transport: tr}}, nil
}
