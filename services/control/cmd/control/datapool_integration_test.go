//go:build integration

// End-to-end Data Pool / data room slice through the real HTTP stack (Routes +
// guard + pool.Service), real PostgreSQL (fresh database, non-superuser owner,
// NOBYPASSRLS runtime role) and real OIDC token validation (go-oidc against a
// discovery document + JWKS). The IdP is a local in-process issuer by default;
// set BLACKBOX_TEST_KEYCLOAK_ISSUER (+ BLACKBOX_TEST_KEYCLOAK_USERS_FILE) to run
// the same scenarios against the real Keycloak of infra/dev/datapool.
// Every response is validated against packages/contracts/openapi.yaml.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers"
	"github.com/getkin/kin-openapi/routers/gorillamux"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
)

var testUsers = map[string]string{
	"acme-admin":   "acme-admin@example.test",
	"acme-analyst": "acme-analyst@example.test",
	"globex-admin": "globex-admin@example.test",
	"investor-one": "investor-one@example.test",
	"investor-two": "investor-two@example.test",
	"outsider":     "outsider@example.test",
}

// mfaUsers are enrolled in TOTP in Keycloak (kc-setup.sh) and get amr
// ["pwd","otp"] from the local issuer; everyone else authenticates with pwd only.
// acme-admin needs it for the step-up actions (member add, hold, purge, device,
// kill); other users get an MFA token through the "<user>+mfa" alias of e.token
// (globex-admin must stay password-only for the redemption step-up tests).
var mfaUsers = []string{"investor-one", "investor-two", "acme-admin"}

type e2e struct {
	idp       testIdP
	local     *localIdP // nil with Keycloak
	srv       *httptest.Server
	svc       *pool.Service
	owner     *pgxpool.Pool
	app       *pgxpool.Pool
	sc        db.Scoper
	router    routers.Router
	errSchema *openapi3.Schema
	appRole   string
	tokens    map[string]string
	minted    map[string]time.Time

	// DATA-04: separate ledger database, writer store and the reconciler.
	super    *pgx.Conn
	dbName   string
	ledgerDB string
	ledger   ledger.Store // writer pool + verification key
	rec      db.Reconciler

	// Supervisor login roles by kind and their pools (tenant kill, tenant audit, admin, auditor).
	supRoles map[supervisor.Role]string
	supPools []*pgxpool.Pool
	// operator-command environment (control adopt / close-adoption)
	opEnv map[string]string
}

// testStepUp is the redemption requirement used by the suite (production
// values come from BLACKBOX_REDEEM_STEPUP_*).
var testStepUp = auth.StepUp{AMR: []string{"otp", "hwk"}, MaxAge: 15 * time.Minute}

func pgURL(t *testing.T, dsn, dbName, user, pass string) string {
	u, err := url.Parse(dsn)
	if err != nil {
		t.Fatal(err)
	}
	u.Path, u.User = "/"+dbName, url.UserPassword(user, pass)
	return u.String()
}

func mustRand(n int) string { b := make([]byte, n); _, _ = rand.Read(b); return hex.EncodeToString(b) }

func setupE2E(t *testing.T) *e2e {
	t.Helper()
	ctx := context.Background()
	dsn := os.Getenv("BLACKBOX_TEST_PG_OWNER_DSN")
	if dsn == "" {
		t.Fatal("BLACKBOX_TEST_PG_OWNER_DSN not set (integration tests never skip silently)")
	}
	super, err := pgx.Connect(ctx, dsn)
	if err != nil {
		t.Fatal(err)
	}
	e := &e2e{tokens: map[string]string{}, minted: map[string]time.Time{}, super: super}
	ownerRole, appRole, dbName := "bb_mig_"+mustRand(4), "bb_app_"+mustRand(4), "bb_e2e_"+mustRand(6)
	lgOwner, lgWriter := "bb_lgown_"+mustRand(4), "bb_lgw_"+mustRand(4)
	ownerPass, appPass, lgOwnerPass, lgWriterPass := mustRand(16), mustRand(16), mustRand(16), mustRand(16)
	e.appRole, e.dbName, e.ledgerDB = appRole, dbName, dbName+"_ledger"
	for _, s := range []string{
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", ownerRole, ownerPass),
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", appRole, appPass),
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", lgOwner, lgOwnerPass),
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", lgWriter, lgWriterPass),
		fmt.Sprintf("CREATE DATABASE %s OWNER %s", dbName, ownerRole),
		fmt.Sprintf("CREATE DATABASE %s OWNER %s", e.ledgerDB, lgOwner),
	} {
		if _, err := super.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		for _, d := range []string{dbName, e.ledgerDB, dbName + "_bk", dbName + "_old"} {
			_, _ = super.Exec(ctx, "DROP DATABASE IF EXISTS "+d+" WITH (FORCE)")
		}
		for _, r := range []string{appRole, ownerRole, lgWriter, lgOwner} {
			_, _ = super.Exec(ctx, "DROP ROLE IF EXISTS "+r)
		}
		super.Close(ctx)
	})
	lkey := make([]byte, 32)
	_, _ = rand.Read(lkey)
	lc, err := pgx.Connect(ctx, pgURL(t, dsn, e.ledgerDB, lgOwner, lgOwnerPass))
	if err != nil {
		t.Fatal(err)
	}
	skey := make([]byte, 32)
	_, _ = rand.Read(skey)
	if err := errors.Join(ledger.Init(ctx, lc), ledger.SetKey(ctx, lc, lkey), ledger.SetStateKey(ctx, lc, skey), ledger.GrantWriter(ctx, lc, lgWriter)); err != nil {
		t.Fatal(err)
	}
	lc.Close(ctx)
	lp, err := pgxpool.New(ctx, pgURL(t, dsn, e.ledgerDB, lgWriter, lgWriterPass))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(lp.Close)
	e.ledger = ledger.Store{Pool: lp, Key: lkey, StateKey: skey}
	oc, err := pgx.Connect(ctx, pgURL(t, dsn, dbName, ownerRole, ownerPass))
	if err != nil {
		t.Fatal(err)
	}
	defer oc.Close(ctx)
	key := make([]byte, 32)
	_, _ = rand.Read(key)
	if err := db.Migrate(ctx, oc); err != nil {
		t.Fatal(err)
	}
	if err := db.GrantApp(ctx, oc, appRole); err != nil {
		t.Fatal(err)
	}
	// Supervisor roles: the console's tenant-bound kill/audit roles (migration
	// 0202), and the global admin/auditor roles, which control must refuse.
	sup := map[supervisor.Role]string{}
	supPass := mustRand(16)
	for _, k := range []supervisor.Role{supervisor.RoleTenantKill, supervisor.RoleTenantAudit, supervisor.RoleAdmin, supervisor.RoleAuditor} {
		r := "bb_sup" + strings.ReplaceAll(string(k), "_", "") + "_" + mustRand(3)
		if _, err := super.Exec(ctx, fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", r, supPass)); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _, _ = e.super.Exec(context.Background(), "DROP ROLE IF EXISTS "+r) })
		if err := supervisor.Grant(ctx, oc, k, r); err != nil {
			t.Fatal(err)
		}
		sup[k] = r
		sp, err := pgxpool.New(ctx, pgURL(t, dsn, dbName, r, supPass))
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(sp.Close)
		e.supPools = append(e.supPools, sp)
	}
	e.supRoles = sup
	supKillPool, supAuditPool := e.supPools[0], e.supPools[1]
	if err := errors.Join(db.SetScopeKey(ctx, oc, key), db.SetLedgerKey(ctx, oc, lkey)); err != nil {
		t.Fatal(err)
	}
	e.sc = db.Scoper{Key: key, TTL: 30 * time.Second}
	kf := t.TempDir() + "/scope.key"
	if err := os.WriteFile(kf, []byte(hex.EncodeToString(key)), 0o600); err != nil {
		t.Fatal(err)
	}
	e.opEnv = map[string]string{"BLACKBOX_PG_OWNER_DSN": pgURL(t, dsn, dbName, ownerRole, ownerPass), "BLACKBOX_SCOPE_KEY_FILE": kf,
		"BLACKBOX_LEDGER_DSN": pgURL(t, dsn, e.ledgerDB, lgWriter, lgWriterPass)}
	if e.owner, err = pgxpool.New(ctx, pgURL(t, dsn, dbName, ownerRole, ownerPass)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.owner.Close)
	if e.app, err = db.NewPool(ctx, pgURL(t, dsn, dbName, appRole, appPass)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.app.Close)
	lid, err := e.ledger.ID(ctx)
	if err != nil {
		t.Fatal(err)
	}
	e.rec = db.Reconciler{Owner: e.owner, Sc: e.sc, Ledger: e.ledger, LedgerID: lid, DisableAnchor: true}
	// One reconciliation establishes the authorization state; the staleness
	// bound is raised for the suite (the fail-closed tests age it explicitly).
	if _, err := e.owner.Exec(ctx, `UPDATE bb.authz_state SET max_staleness = '1 hour' WHERE id = 1`); err != nil {
		t.Fatal(err)
	}
	e.reconcile(t)

	if iss := os.Getenv("BLACKBOX_TEST_KEYCLOAK_ISSUER"); iss != "" {
		e.idp = newKeycloakIdP(t, iss)
	} else {
		e.local = newLocalIdP(t, testUsers)
		e.idp = e.local
	}
	t.Logf("IdP: %s", e.idp.Name())
	v, err := auth.NewVerifier(ctx, auth.Config{Issuer: e.idp.Issuer(), Audience: "bb-control", AllowedAZP: []string{"bb-portal", "bb-desktop"}})
	if err != nil {
		t.Fatal(err)
	}
	e.svc = &pool.Service{DB: e.app, Scoper: e.sc, Verifier: v, CursorKey: subKey(key, "cursor"), AccountKey: subKey(key, "account-code"),
		Sup: &pool.SupervisorAccess{Kill: supKillPool, Audit: supAuditPool}, Log: slog.New(slog.NewTextHandler(os.Stderr, nil)),
		StepUp: testStepUp, Life: db.Lifecycle{Sc: e.sc, Pool: e.app, Ledger: ledger.Store{Pool: lp, StateKey: skey}, DisableAnchor: true},
		// the scenario server is not the rate-limit test (that one runs on its own server with the defaults)
		RedeemPerSubject: pool.Limit{Burst: 1000, Every: time.Millisecond}, RedeemPerAddr: pool.Limit{Burst: 1000, Every: time.Millisecond},
		AuthFailPerAddr: pool.Limit{Burst: 1000, Every: time.Millisecond},
		// The product default bounds one limiter decision at 2 s and then fails
		// closed (503). On a loaded host a cold pool connection can take longer;
		// this suite tests decisions, not latency (as pool_concurrency does).
		Limiter: pool.PGLimiter{DB: e.app, Timeout: 30 * time.Second}}
	e.srv = httptest.NewServer(Routes(quiet, e.svc.Register))
	t.Cleanup(e.srv.Close)

	doc := loadSpec(t)
	doc.Servers = openapi3.Servers{{URL: e.srv.URL + "/v1"}}
	if e.router, err = gorillamux.NewRouter(doc); err != nil {
		t.Fatal(err)
	}
	e.errSchema = doc.Components.Schemas["Error"].Value
	return e
}

func (e *e2e) reconcile(t *testing.T) db.ReconcileReport {
	t.Helper()
	rep, err := e.rec.Run(context.Background())
	if err != nil {
		t.Fatalf("reconcile: %v", err)
	}
	return rep
}

// ledgerKinds lists the ledger entries recorded for target, in order.
func (e *e2e) ledgerKinds(t *testing.T, target string) []string {
	t.Helper()
	rows, err := e.ledger.Pool.Query(context.Background(), `SELECT kind || coalesce(nullif(':' || detail, ':'), '') FROM entries WHERE target_id = $1 ORDER BY seq`, target)
	if err != nil {
		t.Fatal(err)
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// outboxEvents returns the audit events of a tenant (as the owner, scoped).
func (e *e2e) outboxEvents(t *testing.T, tenant string) []map[string]any {
	t.Helper()
	ctx := context.Background()
	var out []map[string]any
	err := e.sc.InTenant(ctx, e.owner, tenant, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `SELECT payload FROM bb.outbox WHERE kind = 'audit.event' ORDER BY created_at, id`)
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, pgx.RowTo[map[string]any])
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

// token returns a cached access token, minted again when it is within a
// minute of expiry (tokens live 5 minutes; a slow machine runs the suite longer).
func (e *e2e) token(t *testing.T, user string) string {
	// Cached, but re-minted after 2 minutes: the IdP's tokens live 5 minutes
	// and on a loaded host the suite outlives them (an expired cached token
	// then fails a request with 401 that has nothing to do with expiry).
	if tok, ok := e.tokens[user]; ok && time.Since(e.minted[user]) < 2*time.Minute {
		return tok
	}
	var tok string
	if base, ok := strings.CutSuffix(user, "+mfa"); ok && e.local != nil {
		tok = e.local.mint(t, e.local.key, base, map[string]any{"amr": []string{"pwd", "otp"}})
	} else if base, ok := strings.CutSuffix(user, "+desktop"); ok && e.local != nil {
		// the BLACKBOX Desktop client (protected uploads), with MFA
		tok = e.local.mint(t, e.local.key, base, map[string]any{"amr": []string{"pwd", "otp"}, "azp": "bb-desktop"})
	} else {
		tok = e.idp.Token(t, user)
	}
	e.tokens[user], e.minted[user] = tok, time.Now()
	return tok
}

type resp struct {
	status int
	body   map[string]any
	raw    []byte
	hdr    http.Header
}

func (r resp) str(k string) string { s, _ := r.body[k].(string); return s }

func (r resp) items() []map[string]any {
	var out []map[string]any
	for _, x := range r.body["items"].([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

func ids(items []map[string]any, key string) []string {
	var out []string
	for _, it := range items {
		out = append(out, it[key].(string))
	}
	slices.Sort(out)
	return out
}

// do sends a request as user ("" = anonymous, "raw:<tok>" = that token) and
// validates request and response against the contract.
func (e *e2e) do(t *testing.T, user, method, path string, body any, hdr ...string) resp {
	t.Helper()
	var rd io.Reader
	var bodyBytes []byte
	if body != nil {
		bodyBytes, _ = json.Marshal(body)
		rd = bytes.NewReader(bodyBytes)
	}
	req, _ := http.NewRequest(method, e.srv.URL+path, rd)
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	switch {
	case strings.HasPrefix(user, "raw:"):
		req.Header.Set("Authorization", "Bearer "+strings.TrimPrefix(user, "raw:"))
	case user != "":
		req.Header.Set("Authorization", "Bearer "+e.token(t, user))
	}
	for i := 0; i+1 < len(hdr); i += 2 {
		req.Header.Set(hdr[i], hdr[i+1])
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	raw, _ := io.ReadAll(res.Body)
	res.Body.Close()
	out := resp{status: res.StatusCode, raw: raw, hdr: res.Header}
	_ = json.Unmarshal(raw, &out.body)

	if res.StatusCode >= 400 {
		var b map[string]any
		if err := json.Unmarshal(raw, &b); err != nil || e.errSchema.VisitJSON(b) != nil {
			t.Fatalf("%s %s: error body violates contract: %s", method, path, raw)
		}
		if b["correlation_id"] != res.Header.Get("X-Correlation-ID") {
			t.Fatalf("%s %s: correlation id mismatch", method, path)
		}
		return out
	}
	vreq, _ := http.NewRequest(method, e.srv.URL+path, bytes.NewReader(bodyBytes))
	vreq.Header = req.Header.Clone()
	route, params, err := e.router.FindRoute(vreq)
	if err != nil {
		t.Fatalf("%s %s: served but not in contract: %v", method, path, err)
	}
	in := &openapi3filter.RequestValidationInput{Request: vreq, PathParams: params, Route: route,
		Options: &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}}
	if err := openapi3filter.ValidateRequest(context.Background(), in); err != nil {
		t.Fatalf("%s %s: request violates contract: %v", method, path, err)
	}
	if err := openapi3filter.ValidateResponse(context.Background(), &openapi3filter.ResponseValidationInput{
		RequestValidationInput: in, Status: res.StatusCode, Header: res.Header, Body: io.NopCloser(bytes.NewReader(raw))}); err != nil {
		t.Fatalf("%s %s: response violates contract: %v\n%s", method, path, err, raw)
	}
	return out
}

func (e *e2e) want(t *testing.T, r resp, status int, code string) {
	t.Helper()
	if r.status != status || (code != "" && r.str("code") != code) {
		t.Fatalf("got %d %s, want %d %s", r.status, r.raw, status, code)
	}
}

// subject resolves the user's (iss, sub) like the server does.
func (e *e2e) subject(t *testing.T, user string) string {
	c := claims(t, e.token(t, user))
	var id string
	if err := e.owner.QueryRow(context.Background(), `SELECT bb.resolve_subject($1, $2)::text`, c["iss"], c["sub"]).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// spec is the membership of user with role, bound to the user's (iss, sub).
func (e *e2e) spec(t *testing.T, user, role string) db.MembershipSpec {
	c := claims(t, e.token(t, user))
	iss, _ := c["iss"].(string)
	sub, _ := c["sub"].(string)
	return db.MembershipSpec{Issuer: iss, Subject: sub, Role: role, DisplayName: user}
}

// provision creates a tenant with one workspace and an owner membership: the
// IAM provisioning path (out of scope here), done as the schema owner. The
// membership is created through the ledger (DATA-06).
func (e *e2e) provision(t *testing.T, slug, admin string) (tenant, ws string) {
	ctx := context.Background()
	tenant = randUUID()
	sp := e.spec(t, admin, "owner")
	err := e.sc.InTenant(ctx, e.owner, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO bb.tenants(id, slug, product) VALUES ($1, $2, 'data_pool')`, tenant, slug); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO bb.workspaces(tenant_id, name) VALUES ($1, 'main') RETURNING id::text`, tenant).Scan(&ws); err != nil {
			return err
		}
		_, err := e.svc.Life.CreateMembershipTx(ctx, tx, tenant, sp)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return tenant, ws
}

func (e *e2e) addMember(t *testing.T, tenant, user, role string) string {
	id, err := e.svc.Life.CreateMembership(context.Background(), tenant, e.spec(t, user, role))
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func TestDataPoolE2E(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	acme, acmeWS := e.provision(t, "acme", "acme-admin")
	globex, globexWS := e.provision(t, "globex", "globex-admin")
	analyst := e.addMember(t, acme, "acme-analyst", "member")

	// ---------------------------------------------------------------- authn
	t.Run("authentication: no, garbage, foreign-key and wrong-claim tokens are AUTH_REQUIRED", func(t *testing.T) {
		e.want(t, e.do(t, "", "GET", "/v1/datasets", nil), 401, "AUTH_REQUIRED")
		e.want(t, e.do(t, "raw:not-a-jwt", "GET", "/v1/datasets", nil), 401, "AUTH_REQUIRED")
		if e.local == nil {
			t.Log("signature/claim forgeries are exercised in local-issuer mode only")
			return
		}
		other, _ := rsa.GenerateKey(rand.Reader, 2048)
		for name, tok := range map[string]string{
			"foreign signing key": e.local.mint(t, other, "acme-admin", nil),
			"wrong audience":      e.local.mint(t, e.local.key, "acme-admin", map[string]any{"aud": []string{"account"}}),
			"wrong azp":           e.local.mint(t, e.local.key, "acme-admin", map[string]any{"azp": "evil-client"}),
			"ID token typ":        e.local.mint(t, e.local.key, "acme-admin", map[string]any{"typ": "ID"}),
			"expired":             e.local.mint(t, e.local.key, "acme-admin", map[string]any{"exp": time.Now().Add(-time.Minute).Unix()}),
			"wrong issuer":        e.local.mint(t, e.local.key, "acme-admin", map[string]any{"iss": "https://evil.example"}),
		} {
			if r := e.do(t, "raw:"+tok, "GET", "/v1/datasets", nil); r.status != 401 {
				t.Errorf("%s: got %d", name, r.status)
			}
		}
	})

	t.Run("tenant comes from membership only", func(t *testing.T) {
		e.want(t, e.do(t, "outsider", "GET", "/v1/datasets", nil), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "outsider", "GET", "/v1/datasets", nil, pool.TenantHeader, acme), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "GET", "/v1/datasets", nil, pool.TenantHeader, acme), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "GET", "/v1/datasets", nil, pool.TenantHeader, "not-a-uuid"), 404, "NOT_FOUND")
		me := e.do(t, "acme-admin", "GET", "/v1/me", nil)
		e.want(t, me, 200, "")
		if ms := me.body["memberships"].([]any); len(ms) != 1 || ms[0].(map[string]any)["tenant_id"] != acme {
			t.Fatalf("me: %s", me.raw)
		}
	})

	// ------------------------------------------------------------- POOL-01
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": acmeWS, "name": "Series A", "description": "fundraise"})
	e.want(t, ds, 201, "")
	dsID := ds.str("id")
	fin := e.do(t, "acme-admin", "POST", "/v1/datasets/"+dsID+"/folders", map[string]any{"name": "finance"})
	e.want(t, fin, 201, "")
	finID := fin.str("id")
	mkAsset := func(user, name, class string, tags []string) string {
		t.Helper()
		r := e.do(t, user, "POST", "/v1/assets", map[string]any{"dataset_id": dsID, "folder_id": finID, "name": name,
			"content_type": "application/pdf", "classification": class, "tags": tags,
			"provenance": map[string]any{"source": "upload", "note": "board pack"}, "retention_until": "2030-12-31"})
		e.want(t, r, 201, "")
		return r.str("id")
	}
	a1 := mkAsset("acme-admin", "cap-table.pdf", "confidential", []string{"finance", "cap-table"})
	a2 := mkAsset("acme-admin", "term-sheet.pdf", "restricted", []string{"legal"})
	a3 := mkAsset("acme-admin", "pitch.pdf", "internal", []string{"finance"})
	// a member may create assets only in a dataset it can see: before the grant, Series A is hidden from the analyst
	hidden := e.do(t, "acme-analyst", "POST", "/v1/assets", map[string]any{"dataset_id": dsID, "name": "probe.pdf",
		"content_type": "application/pdf", "classification": "internal", "tags": []string{}, "provenance": map[string]any{"source": "upload", "note": ""}})
	e.want(t, hidden, 404, "NOT_FOUND")
	g := e.do(t, "acme-admin", "POST", "/v1/assets/"+a1+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"metadata"}})
	e.want(t, g, 201, "")
	a4 := mkAsset("acme-analyst", "model.xlsx", "internal", []string{"finance"})
	gID := g.str("id")

	gds := e.do(t, "globex-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": globexWS, "name": "Seed"})
	e.want(t, gds, 201, "")

	t.Run("POOL-01 user sees only authorized metadata and counts", func(t *testing.T) {
		count := func(user string) float64 {
			r := e.do(t, user, "GET", "/v1/datasets", nil)
			e.want(t, r, 200, "")
			if len(r.items()) != 1 {
				t.Fatalf("%s sees %d datasets: %s", user, len(r.items()), r.raw)
			}
			return r.items()[0]["asset_count"].(float64)
		}
		if n := count("acme-admin"); n != 4 {
			t.Errorf("admin dataset count %v want 4", n)
		}
		if n := count("acme-analyst"); n != 2 {
			t.Errorf("analyst dataset count %v want 2 (own + granted)", n)
		}
		r := e.do(t, "acme-analyst", "GET", "/v1/assets?dataset_id="+dsID, nil)
		e.want(t, r, 200, "")
		if got := ids(r.items(), "id"); !slices.Equal(got, sortedOf(a1, a4)) || r.body["total"].(float64) != 2 {
			t.Fatalf("analyst assets %v total %v", got, r.body["total"])
		}
		f := e.do(t, "acme-analyst", "GET", "/v1/datasets/"+dsID+"/folders", nil)
		if f.items()[0]["asset_count"].(float64) != 2 {
			t.Errorf("analyst folder count: %s", f.raw)
		}
		one := e.do(t, "acme-analyst", "GET", "/v1/datasets/"+dsID, nil)
		if one.body["asset_count"].(float64) != 2 {
			t.Errorf("analyst dataset (single) count: %s", one.raw)
		}
		e.want(t, e.do(t, "acme-analyst", "GET", "/v1/assets/"+a2, nil), 404, "NOT_FOUND")
		// a dataset/folder without any visible asset is itself invisible to a member
		hid := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": acmeWS, "name": "Acquisition target X"})
		e.want(t, hid, 201, "")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/datasets/"+hid.str("id")+"/folders", map[string]any{"name": "secret"}), 201, "")
		e.want(t, e.do(t, "acme-analyst", "GET", "/v1/datasets/"+hid.str("id"), nil), 404, "NOT_FOUND")
		e.want(t, e.do(t, "acme-analyst", "GET", "/v1/datasets/"+hid.str("id")+"/folders", nil), 404, "NOT_FOUND")
		if r := e.do(t, "acme-analyst", "GET", "/v1/datasets", nil); len(r.items()) != 1 || strings.Contains(string(r.raw), "Acquisition") {
			t.Fatalf("analyst sees hidden dataset: %s", r.raw)
		}
		if r := e.do(t, "acme-admin", "GET", "/v1/datasets", nil); len(r.items()) != 2 {
			t.Fatalf("admin datasets: %s", r.raw)
		}
		e.want(t, e.do(t, "acme-analyst", "GET", "/v1/assets/"+a1, nil), 200, "")
		tag := e.do(t, "acme-analyst", "GET", "/v1/assets?tag=cap-table", nil)
		if got := ids(tag.items(), "id"); !slices.Equal(got, []string{a1}) {
			t.Errorf("tag filter %v", got)
		}
		e.want(t, e.do(t, "acme-analyst", "POST", "/v1/assets/"+a4+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"view"}}), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "acme-analyst", "POST", "/v1/datasets", map[string]any{"workspace_id": acmeWS, "name": "x"}), 403, "ACCESS_DENIED")
	})

	t.Run("POOL-01 revocation removes metadata and count", func(t *testing.T) {
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/grants/"+gID+"/revoke", nil), 200, "")
		e.want(t, e.do(t, "acme-analyst", "GET", "/v1/assets/"+a1, nil), 404, "NOT_FOUND")
		r := e.do(t, "acme-analyst", "GET", "/v1/datasets", nil)
		if r.items()[0]["asset_count"].(float64) != 1 {
			t.Fatalf("after revoke: %s", r.raw)
		}
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/grants/"+gID+"/revoke", nil), 404, "NOT_FOUND") // once
		if k := kindsOnly(e.ledgerKinds(t, gID)); !slices.Equal(k, []string{"grant.create", "grant.revoke"}) {
			t.Fatalf("revocation not in the ledger exactly once: %v", k)
		}
		// no path around the ledger: the runtime role cannot touch tracked columns
		for _, q := range []string{`UPDATE bb.grants SET revoked_at = NULL WHERE id = $1`, `UPDATE bb.grants SET revoked_at = now() WHERE id = $1`} {
			err := e.sc.InTenant(ctx, e.app, acme, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q, gID); return err })
			if err == nil || !strings.Contains(err.Error(), "42501") {
				t.Errorf("%s: %v", q, err)
			}
		}
	})

	t.Run("POOL-01 two tenants: foreign catalog is invisible and unreferenceable", func(t *testing.T) {
		r := e.do(t, "globex-admin", "GET", "/v1/datasets", nil)
		if got := ids(r.items(), "id"); !slices.Equal(got, []string{gds.str("id")}) || r.items()[0]["asset_count"].(float64) != 0 {
			t.Fatalf("globex sees %s", r.raw)
		}
		for _, p := range []string{"/v1/datasets/" + dsID, "/v1/datasets/" + dsID + "/folders", "/v1/assets/" + a1} {
			e.want(t, e.do(t, "globex-admin", "GET", p, nil), 404, "NOT_FOUND")
		}
		if r := e.do(t, "globex-admin", "GET", "/v1/assets", nil); r.body["total"].(float64) != 0 {
			t.Fatalf("globex asset total %s", r.raw)
		}
		// writes naming acme objects from globex
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/assets", map[string]any{"dataset_id": dsID, "name": "x.pdf", "content_type": "application/pdf",
			"provenance": map[string]any{"source": "manual"}}), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/datasets/"+dsID+"/folders", map[string]any{"name": "x"}), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": acmeWS, "name": "x"}), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/assets/"+a1+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"metadata"}}), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/grants/"+gID+"/revoke", nil), 404, "NOT_FOUND")
		// a globex admin cannot grant one of its assets to an acme membership either
		ga := e.do(t, "globex-admin", "POST", "/v1/assets", map[string]any{"dataset_id": gds.str("id"), "name": "g.pdf", "content_type": "application/pdf",
			"provenance": map[string]any{"source": "manual"}})
		e.want(t, ga, 201, "")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/assets/"+ga.str("id")+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"metadata"}}), 404, "NOT_FOUND")
	})

	t.Run("POOL-01 pagination: tenant/actor-bound cursors", func(t *testing.T) {
		p1 := e.do(t, "acme-admin", "GET", "/v1/assets?limit=3", nil)
		e.want(t, p1, 200, "")
		cur := p1.str("next_cursor")
		if len(p1.items()) != 3 || cur == "" || p1.body["total"].(float64) != 4 {
			t.Fatalf("page1 %s", p1.raw)
		}
		p2 := e.do(t, "acme-admin", "GET", "/v1/assets?limit=3&cursor="+url.QueryEscape(cur), nil)
		all := append(ids(p1.items(), "id"), ids(p2.items(), "id")...)
		slices.Sort(all)
		if !slices.Equal(all, sortedOf(a1, a2, a3, a4)) || p2.str("next_cursor") != "" {
			t.Fatalf("pages %v / %s", all, p2.raw)
		}
		e.want(t, e.do(t, "acme-analyst", "GET", "/v1/assets?limit=3&cursor="+url.QueryEscape(cur), nil), 400, "INVALID_REQUEST")
		e.want(t, e.do(t, "globex-admin", "GET", "/v1/assets?limit=3&cursor="+url.QueryEscape(cur), nil), 400, "INVALID_REQUEST")
		e.want(t, e.do(t, "acme-admin", "GET", "/v1/assets?limit=3&tag=finance&cursor="+url.QueryEscape(cur), nil), 400, "INVALID_REQUEST")
		e.want(t, e.do(t, "acme-admin", "GET", "/v1/assets?limit=999", nil), 400, "INVALID_REQUEST")
	})

	t.Run("POOL-01 retention and tombstone/restore through the DATA-04 lifecycle", func(t *testing.T) {
		// a1..a4 were created with retention_until 2030-12-31: the floor is in bb.assets and ledgered
		var floor time.Time
		_ = e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT retain_until FROM bb.assets WHERE id = $1`, a1).Scan(&floor)
		})
		if !floor.Equal(time.Date(2031, 1, 1, 0, 0, 0, 0, time.UTC)) {
			t.Fatalf("retain_until %v", floor)
		}
		if k := e.ledgerKinds(t, a1); len(k) != 1 || !strings.HasPrefix(k[0], "asset.retention:") {
			t.Fatalf("retention not ledgered: %v", k)
		}
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+a1+"/tombstone", nil), 409, "CONFLICT") // under retention
		free := e.do(t, "acme-admin", "POST", "/v1/assets", map[string]any{"dataset_id": dsID, "name": "draft.pdf", "content_type": "application/pdf",
			"provenance": map[string]any{"source": "manual"}})
		e.want(t, free, 201, "")
		a5 := free.str("id")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+a5+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"metadata"}}), 201, "")
		e.want(t, e.do(t, "acme-analyst", "GET", "/v1/assets/"+a5, nil), 200, "")
		e.want(t, e.do(t, "acme-analyst", "POST", "/v1/assets/"+a5+"/tombstone", nil), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/assets/"+a5+"/tombstone", nil), 404, "NOT_FOUND")
		ts := e.do(t, "acme-admin", "POST", "/v1/assets/"+a5+"/tombstone", nil)
		e.want(t, ts, 200, "")
		if ts.str("lifecycle") != "tombstoned" {
			t.Fatalf("tombstone %s", ts.raw)
		}
		e.want(t, e.do(t, "acme-analyst", "GET", "/v1/assets/"+a5, nil), 404, "NOT_FOUND") // gone for members at once
		rs := e.do(t, "acme-admin", "POST", "/v1/assets/"+a5+"/restore", nil)
		e.want(t, rs, 200, "")
		if rs.str("lifecycle") != "active" {
			t.Fatalf("restore %s", rs.raw)
		}
		e.want(t, e.do(t, "acme-analyst", "GET", "/v1/assets/"+a5, nil), 200, "")
		if k := e.ledgerKinds(t, a5); !slices.Equal(k, []string{"asset.tombstone", "asset.restore"}) {
			t.Fatalf("lifecycle ledger %v", k)
		}
		err := e.sc.InTenant(ctx, e.app, acme, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE bb.assets SET lifecycle = 'tombstoned', tombstoned_at = now(), purge_after = now() WHERE id = $1`, a5)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "42501") {
			t.Fatalf("app changed lifecycle directly: %v", err)
		}
	})

	t.Run("POOL-01 input validation", func(t *testing.T) {
		bad := []map[string]any{
			{"dataset_id": dsID, "name": "../etc/passwd", "content_type": "application/pdf", "provenance": map[string]any{"source": "upload"}},
			{"dataset_id": dsID, "name": "a.pdf", "content_type": "PDF", "provenance": map[string]any{"source": "upload"}},
			{"dataset_id": dsID, "name": "a.pdf", "content_type": "application/pdf", "tags": []string{"Bad Tag"}, "provenance": map[string]any{"source": "upload"}},
			{"dataset_id": dsID, "name": "a.pdf", "content_type": "application/pdf", "provenance": map[string]any{"source": "rumour"}},
			{"dataset_id": dsID, "name": "a.pdf", "content_type": "application/pdf", "classification": "top-secret", "provenance": map[string]any{"source": "upload"}},
			{"dataset_id": dsID, "name": "a.pdf", "content_type": "application/pdf", "provenance": map[string]any{"source": "upload"}, "tenant_id": globex},
		}
		for i, b := range bad {
			if r := e.do(t, "acme-admin", "POST", "/v1/assets", b); r.status != 400 {
				t.Errorf("bad asset %d accepted: %d %s", i, r.status, r.raw)
			}
		}
	})

	// ------------------------------------------------------------- ROOM-01
	room := e.do(t, "acme-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": acmeWS, "name": "Series A data room", "template": "investor_standard", "nda_required": true})
	e.want(t, room, 201, "")
	roomID := room.str("id")
	folders := map[string]string{}
	for _, f := range room.body["folders"].([]any) {
		f := f.(map[string]any)
		folders[f["key"].(string)] = f["id"].(string)
	}
	t.Run("ROOM-01 template folders and draft state", func(t *testing.T) {
		want := []string{"company", "financial", "ip", "legal", "product", "team"}
		got := []string{}
		for k := range folders {
			got = append(got, k)
		}
		slices.Sort(got)
		if !slices.Equal(got, want) || room.str("state") != "draft" || room.body["published_version"] != nil {
			t.Fatalf("room %s", room.raw)
		}
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": acmeWS, "name": "x", "template": "investor_standard"}), 400, "INVALID_REQUEST")
		e.want(t, e.do(t, "acme-analyst", "POST", "/v1/rooms", map[string]any{"workspace_id": acmeWS, "name": "x", "template": "empty", "nda_required": false}), 403, "ACCESS_DENIED")
	})
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/documents", map[string]any{"asset_id": a1, "folder_id": folders["financial"]}), 201, "")
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/documents", map[string]any{"asset_id": a2, "folder_id": folders["legal"]}), 201, "")

	// ------------------------------------------------------------- ROOM-02
	invite := func(t *testing.T, admin, room, email string) string {
		t.Helper()
		r := e.do(t, admin, "POST", "/v1/rooms/"+room+"/invitations", map[string]any{"email": email, "expires_in_hours": 72})
		e.want(t, r, 201, "")
		return r.str("token")
	}
	redeem := func(user, token string, nda bool) resp {
		return e.do(t, user, "POST", "/v1/invitations/redeem", map[string]any{"token": token, "accept_nda": nda})
	}
	tok1 := invite(t, "acme-admin", roomID, "Investor-One@Example.test")

	t.Run("ROOM-02 a forwarded link alone grants no access", func(t *testing.T) {
		e.want(t, redeem("", tok1, true), 401, "AUTH_REQUIRED")
		e.want(t, redeem("investor-two", tok1, true), 404, "NOT_FOUND") // second real user, verified, MFA, other email
		// users without MFA get the step-up challenge whatever the token (no oracle)
		for _, u := range []string{"outsider", "globex-admin"} {
			r := redeem(u, tok1, true)
			e.want(t, r, 401, "AUTH_REQUIRED")
			if !strings.Contains(r.hdr.Get("WWW-Authenticate"), `error="insufficient_user_authentication"`) {
				t.Fatalf("%s: no RFC 9470 challenge: %v", u, r.hdr)
			}
		}
		for _, u := range []string{"investor-two", "outsider"} {
			if ms := e.do(t, u, "GET", "/v1/me", nil).body["memberships"].([]any); len(ms) != 0 {
				t.Fatalf("%s gained a membership from a forwarded link", u)
			}
			e.want(t, e.do(t, u, "GET", "/v1/rooms/"+roomID, nil, pool.TenantHeader, acme), 404, "NOT_FOUND")
		}
		if e.local != nil {
			unverified := e.local.mint(t, e.local.key, "investor-one", map[string]any{"email_verified": false})
			e.want(t, redeem("raw:"+unverified, tok1, true), 404, "NOT_FOUND")
		}
		e.want(t, redeem("investor-one", strings.Replace(tok1, tok1[10:12], "zz", 1), true), 404, "NOT_FOUND")
		e.want(t, redeem("investor-one", "bbi1_short", true), 400, "INVALID_REQUEST")
	})

	t.Run("ROOM-02 step-up MFA is required to redeem, and a refusal consumes nothing", func(t *testing.T) {
		if e.local == nil { // the real Keycloak must emit what the policy checks
			if amr := fmt.Sprint(claims(t, e.token(t, "investor-one"))["amr"]); !strings.Contains(amr, "otp") {
				t.Fatalf("keycloak token of an OTP user has amr %s", amr)
			}
			if amr := fmt.Sprint(claims(t, e.token(t, "outsider"))["amr"]); strings.Contains(amr, "otp") {
				t.Fatalf("keycloak token of a password-only user has amr %s", amr)
			}
		}
		tokO := invite(t, "acme-admin", roomID, "outsider@example.test") // the rightful invitee, but no MFA
		r := redeem("outsider", tokO, true)
		e.want(t, r, 401, "AUTH_REQUIRED")
		if c := r.hdr.Get("WWW-Authenticate"); !strings.Contains(c, "insufficient_user_authentication") || !strings.Contains(c, "max_age=900") {
			t.Fatalf("challenge %q", c)
		}
		if ms := e.do(t, "outsider", "GET", "/v1/me", nil).body["memberships"].([]any); len(ms) != 0 {
			t.Fatal("step-up refusal created a membership")
		}
		var redeemed bool
		_ = e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT redeemed_at IS NOT NULL FROM bb.invitations WHERE token_sha256 = $1`, sha256Of(tokO)).Scan(&redeemed)
		})
		if redeemed {
			t.Fatal("step-up refusal consumed the invitation")
		}
		if e.local != nil {
			now := time.Now()
			for name, o := range map[string]map[string]any{
				"password only":    {"amr": []string{"pwd"}},
				"no amr":           {"amr": nil},
				"stale auth_time":  {"auth_time": now.Add(-time.Hour).Unix()},
				"no auth_time":     {"auth_time": nil},
				"future auth_time": {"auth_time": now.Add(10 * time.Minute).Unix()},
				"amr as acr only":  {"amr": nil, "acr": "otp"},
			} {
				if r := redeem("raw:"+e.local.mint(t, e.local.key, "investor-one", o), tok1, true); r.status != 401 {
					t.Errorf("%s: got %d %s", name, r.status, r.raw)
				}
			}
		}
	})

	t.Run("ROOM-02 NDA acknowledgment, single use, invitee only", func(t *testing.T) {
		r := redeem("investor-one", tok1, false)
		e.want(t, r, 200, "")
		if r.str("status") != "nda_required" {
			t.Fatalf("nda: %s", r.raw)
		}
		r = redeem("investor-one", tok1, true) // not consumed by the NDA prompt nor by the forwarded attempts
		e.want(t, r, 200, "")
		if r.str("status") != "redeemed" || r.str("tenant_id") != acme || r.str("room_id") != roomID {
			t.Fatalf("redeem: %s", r.raw)
		}
		e.want(t, redeem("investor-one", tok1, true), 404, "NOT_FOUND")
		e.want(t, redeem("investor-two", tok1, true), 404, "NOT_FOUND")
		me := e.do(t, "investor-one", "GET", "/v1/me", nil)
		if ms := me.body["memberships"].([]any); len(ms) != 1 || ms[0].(map[string]any)["role"] != "guest" {
			t.Fatalf("me %s", me.raw)
		}
	})

	t.Run("ROOM-02 token stored only as SHA-256; expired invitation refused", func(t *testing.T) {
		sum := sha256.Sum256([]byte(tok1))
		var n int
		err := e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			if err := tx.QueryRow(ctx, `SELECT count(*) FROM bb.invitations WHERE token_sha256 = $1`, sum[:]).Scan(&n); err != nil {
				return err
			}
			var leak bool
			if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bb.invitations i WHERE i::text LIKE '%' || $1 || '%')
				OR EXISTS (SELECT 1 FROM bb.outbox o WHERE o::text LIKE '%' || $1 || '%')`, tok1[5:]).Scan(&leak); err != nil || leak {
				return fmt.Errorf("token material stored: leak=%v err=%v", leak, err)
			}
			_, err := tx.Exec(ctx, `INSERT INTO bb.invitations(tenant_id, room_id, invited_email, token_sha256, expires_at)
				VALUES ($1, $2, 'investor-two@example.test', $3, now() - interval '1 minute')`, acme, roomID, sha256Of("bbi1_"+strings.Repeat("e", 43)))
			return err
		})
		if err != nil || n != 1 {
			t.Fatalf("hash rows %d err %v", n, err)
		}
		e.want(t, redeem("investor-two", "bbi1_"+strings.Repeat("e", 43), true), 404, "NOT_FOUND")
	})

	t.Run("ROOM-01 guests see only explicitly published versions", func(t *testing.T) {
		e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID, nil), 404, "NOT_FOUND") // draft only
		e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID+"/documents", nil), 404, "NOT_FOUND")
		if r := e.do(t, "investor-one", "GET", "/v1/rooms", nil); len(r.items()) != 0 {
			t.Fatalf("draft room listed: %s", r.raw)
		}
		pub := e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/publish", nil)
		e.want(t, pub, 200, "")
		docs := e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID+"/documents", nil)
		e.want(t, docs, 200, "")
		if got := ids(docs.items(), "asset_id"); !slices.Equal(got, sortedOf(a1, a2)) {
			t.Fatalf("v1 docs %v", got)
		}
		gr := e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID, nil)
		if _, has := gr.body["draft_version"]; has {
			t.Fatalf("guest sees draft metadata: %s", gr.raw)
		}
		// edit: add a3, remove a2 -> new draft; guest still sees v1
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/documents", map[string]any{"asset_id": a3, "folder_id": folders["company"]}), 201, "")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/documents/"+a2+"/remove", nil), 200, "")
		docs = e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID+"/documents", nil)
		if got := ids(docs.items(), "asset_id"); !slices.Equal(got, sortedOf(a1, a2)) || docs.body["version"].(map[string]any)["seq"].(float64) != 1 {
			t.Fatalf("guest sees unpublished edit: %s", docs.raw)
		}
		e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID+"/documents?version=draft", nil), 404, "NOT_FOUND")
		draft := e.do(t, "acme-admin", "GET", "/v1/rooms/"+roomID+"/documents?version=draft", nil)
		if got := ids(draft.items(), "asset_id"); !slices.Equal(got, sortedOf(a1, a3)) {
			t.Fatalf("draft %v", got)
		}
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/publish", nil), 200, "")
		docs = e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID+"/documents", nil)
		if got := ids(docs.items(), "asset_id"); !slices.Equal(got, sortedOf(a1, a3)) {
			t.Fatalf("v2 docs %v", got)
		}
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/publish", nil), 409, "CONFLICT") // no draft
		// guests have no catalog access, cannot manage the room
		e.want(t, e.do(t, "investor-one", "GET", "/v1/assets/"+a2, nil), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "investor-one", "GET", "/v1/datasets", nil), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "investor-one", "POST", "/v1/rooms/"+roomID+"/publish", nil), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "investor-one", "POST", "/v1/rooms/"+roomID+"/invitations", map[string]any{"email": "x@example.test", "expires_in_hours": 1}), 403, "ACCESS_DENIED")
	})

	t.Run("ROOM-01 published versions are immutable in the database", func(t *testing.T) {
		err := e.sc.InTenant(ctx, e.app, acme, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE pool.room_items SET removed_at = now() WHERE room_id = $1 AND removed_at IS NULL
				AND room_version_id = (SELECT id FROM pool.room_versions WHERE room_id = $1 AND seq = 1)`, roomID)
			return err
		})
		if err == nil || !strings.Contains(err.Error(), "BB409") {
			t.Fatalf("app edited a published version: %v", err)
		}
		err = e.sc.InTenant(ctx, e.app, acme, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE pool.room_versions SET published_at = now() - interval '1 day' WHERE room_id = $1 AND seq = 1`, roomID)
			return err
		})
		if err == nil {
			t.Fatal("app re-published a version")
		}
	})

	t.Run("ROOM-01/02 two tenants", func(t *testing.T) {
		for _, p := range []string{"/v1/rooms/" + roomID, "/v1/rooms/" + roomID + "/documents"} {
			e.want(t, e.do(t, "globex-admin", "GET", p, nil), 404, "NOT_FOUND")
		}
		if r := e.do(t, "globex-admin", "GET", "/v1/rooms", nil); len(r.items()) != 0 {
			t.Fatalf("globex sees rooms %s", r.raw)
		}
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/rooms/"+roomID+"/publish", nil), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/rooms/"+roomID+"/documents", map[string]any{"asset_id": a1, "folder_id": folders["legal"]}), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/rooms/"+roomID+"/documents/"+a1+"/remove", nil), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/rooms/"+roomID+"/invitations", map[string]any{"email": "investor-two@example.test", "expires_in_hours": 1}), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": acmeWS, "name": "x", "template": "empty", "nda_required": false}), 404, "NOT_FOUND")
		// acme admin cannot put a globex asset into an acme room
		var gAsset string
		_ = e.sc.InTenant(ctx, e.owner, globex, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT asset_id::text FROM pool.asset_meta LIMIT 1`).Scan(&gAsset)
		})
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/documents", map[string]any{"asset_id": gAsset, "folder_id": folders["legal"]}), 404, "NOT_FOUND")
	})

	// second guest of acme + multi-tenant guest
	tok2 := invite(t, "acme-admin", roomID, "investor-two@example.test")
	var inv2Mem string
	t.Run("ROOM-02 single use under concurrency: one of 6 parallel redemptions wins", func(t *testing.T) {
		e.token(t, "investor-two") // fetch once, before the goroutines
		res := make(chan resp, 6)
		for range 6 {
			go func() { res <- redeem("investor-two", tok2, true) }()
		}
		won := 0
		for range 6 {
			r := <-res
			switch {
			case r.status == 200 && r.str("status") == "redeemed":
				won++
				inv2Mem = r.str("membership_id")
			case r.status == 404:
			default:
				t.Errorf("unexpected %d %s", r.status, r.raw)
			}
		}
		if won != 1 {
			t.Fatalf("%d redemptions succeeded", won)
		}
	})
	groom := e.do(t, "globex-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": globexWS, "name": "Globex seed room", "template": "empty", "nda_required": false})
	e.want(t, groom, 201, "")
	e.want(t, e.do(t, "globex-admin", "POST", "/v1/rooms/"+groom.str("id")+"/publish", nil), 200, "")
	tok3 := invite(t, "globex-admin+mfa", groom.str("id"), "investor-one@example.test") // invitation.create needs a recent MFA
	if r := redeem("investor-one", tok3, false); r.str("status") != "redeemed" || r.str("tenant_id") != globex {
		t.Fatalf("globex redeem %s", r.raw)
	}

	t.Run("ROOM-02 multi-tenant guest must select, and sees one tenant at a time", func(t *testing.T) {
		e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms", nil), 400, "INVALID_REQUEST")
		ra := e.do(t, "investor-one", "GET", "/v1/rooms", nil, pool.TenantHeader, acme)
		rg := e.do(t, "investor-one", "GET", "/v1/rooms", nil, pool.TenantHeader, globex)
		if !slices.Equal(ids(ra.items(), "id"), []string{roomID}) || !slices.Equal(ids(rg.items(), "id"), []string{groom.str("id")}) {
			t.Fatalf("acme %s / globex %s", ra.raw, rg.raw)
		}
		e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID, nil, pool.TenantHeader, globex), 404, "NOT_FOUND")
		e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms", nil, pool.TenantHeader, randUUID()), 404, "NOT_FOUND")
	})

	// ------------------------------------------------------------- ROOM-04
	t.Run("ROOM-04 guests cannot read other guests' private threads", func(t *testing.T) {
		h := []string{pool.TenantHeader, acme}
		q1 := e.do(t, "investor-one", "POST", "/v1/rooms/"+roomID+"/questions", map[string]any{"body": "Is the cap table fully diluted?", "asset_id": a1}, h...)
		e.want(t, q1, 201, "")
		q2 := e.do(t, "investor-two", "POST", "/v1/rooms/"+roomID+"/questions", map[string]any{"body": "Burn rate?"})
		e.want(t, q2, 201, "")
		// a document not in the published room cannot be asked about
		e.want(t, e.do(t, "investor-two", "POST", "/v1/rooms/"+roomID+"/questions", map[string]any{"body": "?", "asset_id": a2}), 404, "NOT_FOUND")
		mine := func(user string, hdr ...string) []string {
			r := e.do(t, user, "GET", "/v1/rooms/"+roomID+"/questions", nil, hdr...)
			e.want(t, r, 200, "")
			return ids(r.items(), "id")
		}
		if got := mine("investor-one", h...); !slices.Equal(got, []string{q1.str("id")}) {
			t.Fatalf("investor-one sees %v", got)
		}
		if got := mine("investor-two"); !slices.Equal(got, []string{q2.str("id")}) {
			t.Fatalf("investor-two sees %v", got)
		}
		if got := mine("acme-admin"); !slices.Equal(got, sortedOf(q1.str("id"), q2.str("id"))) {
			t.Fatalf("admin sees %v", got)
		}
		ans := e.do(t, "acme-admin", "POST", "/v1/questions/"+q1.str("id")+"/answers", map[string]any{"body": "Yes, fully diluted."})
		e.want(t, ans, 201, "")
		answers := func(user string, hdr ...string) int {
			r := e.do(t, user, "GET", "/v1/rooms/"+roomID+"/questions", nil, hdr...)
			n := 0
			for _, q := range r.items() {
				n += len(q["answers"].([]any))
			}
			return n
		}
		if answers("investor-one", h...) != 0 {
			t.Fatal("unapproved answer visible to asker")
		}
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/answers/"+ans.str("id")+"/approve", nil), 200, "")
		if answers("investor-one", h...) != 1 || answers("investor-two") != 0 {
			t.Fatal("approved answer visibility wrong")
		}
		e.want(t, e.do(t, "investor-two", "POST", "/v1/questions/"+q1.str("id")+"/answers", map[string]any{"body": "x"}), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "globex-admin", "GET", "/v1/rooms/"+roomID+"/questions", nil), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/questions/"+q1.str("id")+"/answers", map[string]any{"body": "x"}), 404, "NOT_FOUND")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/answers/"+ans.str("id")+"/approve", nil), 404, "NOT_FOUND")
		e.want(t, e.do(t, "outsider", "GET", "/v1/rooms/"+roomID+"/questions", nil, pool.TenantHeader, acme), 404, "NOT_FOUND")
	})

	// ------------------------------------------------- revocation (DATA-04)
	t.Run("ROOM-02 guest revocation is ledgered and ends room access at once", func(t *testing.T) {
		h := []string{pool.TenantHeader, acme}
		rv := "/v1/rooms/" + roomID + "/guests/" + inv2Mem + "/revoke"
		e.want(t, e.do(t, "investor-one", "POST", rv, nil, h...), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "acme-analyst", "POST", rv, nil), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "globex-admin", "POST", rv, nil), 404, "NOT_FOUND")
		e.want(t, e.do(t, "investor-two", "GET", "/v1/rooms/"+roomID+"/documents", nil), 200, "")
		r := e.do(t, "acme-admin", "POST", rv, nil)
		e.want(t, r, 200, "")
		gs := r.body["revoked_grants"].([]any)
		if len(gs) != 1 {
			t.Fatalf("revoked %s", r.raw)
		}
		for _, p := range []string{"/v1/rooms/" + roomID, "/v1/rooms/" + roomID + "/documents", "/v1/rooms/" + roomID + "/questions"} {
			e.want(t, e.do(t, "investor-two", "GET", p, nil), 404, "NOT_FOUND")
		}
		if l := e.do(t, "investor-two", "GET", "/v1/rooms", nil); len(l.items()) != 0 {
			t.Fatalf("revoked guest still lists %s", l.raw)
		}
		e.want(t, e.do(t, "investor-two", "POST", "/v1/rooms/"+roomID+"/questions", map[string]any{"body": "still here?"}), 404, "NOT_FOUND")
		if k := kindsOnly(e.ledgerKinds(t, gs[0].(string))); !slices.Equal(k, []string{"grant.create", "grant.revoke"}) {
			t.Fatalf("guest revocation ledger %v", k)
		}
		e.want(t, e.do(t, "acme-admin", "POST", rv, nil), 404, "NOT_FOUND")                             // nothing left to revoke
		e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID+"/documents", nil, h...), 200, "") // other guest unaffected
	})

	t.Run("ROOM-01 a tombstoned document disappears from the published room, restore brings it back", func(t *testing.T) {
		h := []string{pool.TenantHeader, acme}
		x := e.do(t, "acme-admin", "POST", "/v1/assets", map[string]any{"dataset_id": dsID, "name": "deck.pdf", "content_type": "application/pdf",
			"provenance": map[string]any{"source": "manual"}})
		e.want(t, x, 201, "")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/documents", map[string]any{"asset_id": x.str("id"), "folder_id": folders["product"]}), 201, "")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/publish", nil), 200, "")
		docs := func() []string {
			r := e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID+"/documents", nil, h...)
			e.want(t, r, 200, "")
			return ids(r.items(), "asset_id")
		}
		if !slices.Contains(docs(), x.str("id")) {
			t.Fatal("published document missing")
		}
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+x.str("id")+"/tombstone", nil), 200, "")
		if slices.Contains(docs(), x.str("id")) {
			t.Fatal("tombstoned document still served to a guest")
		}
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+x.str("id")+"/restore", nil), 200, "")
		if !slices.Contains(docs(), x.str("id")) {
			t.Fatal("restored document missing")
		}
	})

	t.Run("membership removal is permanent: no access, no re-invitation", func(t *testing.T) {
		tok := invite(t, "acme-admin", roomID, "investor-two@example.test")
		e.want(t, redeem("investor-two", tok, true), 200, "") // re-invited after a room revocation: allowed
		e.want(t, e.do(t, "investor-two", "GET", "/v1/rooms/"+roomID, nil), 200, "")
		var ownerID string
		_ = e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT id::text FROM bb.memberships WHERE role = 'owner'`).Scan(&ownerID)
		})
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/members/"+ownerID+"/remove", nil), 403, "ACCESS_DENIED") // oneself / an owner
		e.want(t, e.do(t, "acme-analyst", "POST", "/v1/members/"+inv2Mem+"/remove", nil), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "globex-admin", "POST", "/v1/members/"+inv2Mem+"/remove", nil), 404, "NOT_FOUND")
		r := e.do(t, "acme-admin", "POST", "/v1/members/"+inv2Mem+"/remove", nil)
		e.want(t, r, 200, "")
		if r.str("status") != "removed" {
			t.Fatalf("remove %s", r.raw)
		}
		e.want(t, e.do(t, "investor-two", "GET", "/v1/rooms/"+roomID, nil), 403, "ACCESS_DENIED")
		if ms := e.do(t, "investor-two", "GET", "/v1/me", nil).body["memberships"].([]any); len(ms) != 0 {
			t.Fatalf("removed guest still has memberships %v", ms)
		}
		// DATA-06: the guest membership's creation (bound to the person) is ledgered too
		if k := e.ledgerKinds(t, inv2Mem); len(k) != 2 || !strings.HasPrefix(k[0], "membership.create:") || k[1] != "membership.status:removed" {
			t.Fatalf("membership ledger %v", k)
		}
		tok = invite(t, "acme-admin", roomID, "investor-two@example.test")
		e.want(t, redeem("investor-two", tok, true), 404, "NOT_FOUND") // permanent
		for _, q := range []string{`UPDATE bb.memberships SET status = 'active' WHERE id = $1`} {
			for name, p := range map[string]*pgxpool.Pool{"app": e.app, "owner": e.owner} {
				err := e.sc.InTenant(ctx, p, acme, func(tx pgx.Tx) error { _, err := tx.Exec(ctx, q, inv2Mem); return err })
				if err == nil {
					t.Errorf("%s reinstated a removed membership", name)
				}
			}
		}
	})

	t.Run("fail closed: stale or missing reconciliation denies every pool request", func(t *testing.T) {
		h := []string{pool.TenantHeader, acme}
		for _, q := range []string{`UPDATE bb.authz_state SET reconciled_at = now() - interval '2 hours'`, `UPDATE bb.authz_state SET reconciled_at = NULL`,
			`UPDATE bb.authz_state SET fingerprint = 'restored-elsewhere'`} {
			if _, err := e.owner.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
			e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID+"/documents", nil, h...), 503, "DEPENDENCY_UNAVAILABLE")
			e.want(t, e.do(t, "acme-admin", "GET", "/v1/assets", nil), 503, "DEPENDENCY_UNAVAILABLE")
			e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/publish", nil), 503, "DEPENDENCY_UNAVAILABLE")
			e.want(t, redeem("investor-one", "bbi1_"+strings.Repeat("f", 43), true), 503, "DEPENDENCY_UNAVAILABLE")
			e.reconcile(t)
			e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID+"/documents", nil, h...), 200, "")
		}
	})

	t.Run("audit: denials are recorded with reason codes and no secrets", func(t *testing.T) {
		reasons := map[string]int{}
		for _, ev := range e.outboxEvents(t, acme) {
			if ev["decision"] == "deny" {
				reasons[ev["action"].(string)+"/"+ev["reason_code"].(string)]++
			}
		}
		for _, want := range []string{"invitation.redeem/IDENTITY_MISMATCH", "invitation.redeem/STEP_UP_REQUIRED", "invitation.redeem/INVITATION_USED",
			"invitation.redeem/INVITATION_EXPIRED", "invitation.redeem/MEMBERSHIP_INACTIVE", "room.guest_revoke/ACCESS_DENIED",
			"asset.tombstone/ACCESS_DENIED", "membership.remove/ACCESS_DENIED", "room.publish/ACCESS_DENIED"} {
			if reasons[want] == 0 {
				t.Errorf("no deny event %s (have %v)", want, reasons)
			}
		}
		// globex probing acme ids is recorded in globex (its own tenant), never in acme
		greasons := map[string]int{}
		for _, ev := range e.outboxEvents(t, globex) {
			if ev["decision"] == "deny" {
				greasons[ev["action"].(string)+"/"+ev["reason_code"].(string)]++
			}
		}
		if greasons["room.guest_revoke/NOT_FOUND"] == 0 || greasons["asset.tombstone/NOT_FOUND"] == 0 {
			t.Errorf("globex deny events %v", greasons)
		}
		var leak bool
		for _, tid := range []string{acme, globex} {
			_ = e.sc.InTenant(ctx, e.owner, tid, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bb.outbox o WHERE o.payload::text ~* '(bbi1_|@example\.test|password|otp_secret|bearer )')`).Scan(&leak)
			})
			if leak {
				t.Errorf("tenant %s: an audit payload contains token, email or credential material", tid)
			}
		}
	})

	t.Run("rate limits: redemption per subject, failed authentication per address (defaults)", func(t *testing.T) {
		v, err := auth.NewVerifier(ctx, auth.Config{Issuer: e.idp.Issuer(), Audience: "bb-control", AllowedAZP: []string{"bb-portal", "bb-desktop"}})
		if err != nil {
			t.Fatal(err)
		}
		svc := &pool.Service{DB: e.svc.DB, Scoper: e.svc.Scoper, Verifier: v, CursorKey: e.svc.CursorKey, Log: e.svc.Log, StepUp: e.svc.StepUp, Life: e.svc.Life,
			Limiter: pool.PGLimiter{DB: e.svc.DB, Timeout: 30 * time.Second}} // default limits, latency bound as above
		srv := httptest.NewServer(Routes(quiet, svc.Register))
		defer srv.Close()
		main := e.srv
		e.srv = srv
		defer func() { e.srv = main }()
		// Buckets refill on the DATABASE clock (one token per Every). Under host
		// load a burst of Burst requests can outlast Every, a token refills
		// mid-burst and the over-limit request is rightly allowed. So the test
		// controls the bucket clock: reset() starts from empty buckets and
		// freeze() moves every bucket's refill reference an hour ahead, so no
		// token refills during the burst. Burst sizes, keys (per subject / per
		// address), the 429 and Retry-After are asserted exactly as before.
		bucketSQL := func(sql string) {
			t.Helper()
			if _, err := e.owner.Exec(ctx, sql); err != nil {
				t.Fatal(err)
			}
		}
		reset := func() { bucketSQL(`DELETE FROM pool.rate_buckets`) }
		freeze := func() {
			bucketSQL(`UPDATE pool.rate_buckets SET at = greatest(at, clock_timestamp()) + interval '1 hour'`)
		}
		reset()
		defer reset() // as if the buckets had refilled: later subtests start unthrottled
		bogus := func(i int) string { return fmt.Sprintf("bbi1_%043d", i) }
		for i := range pool.DefaultRedeemPerSubject.Burst {
			e.want(t, redeem("investor-one", bogus(i), true), 404, "NOT_FOUND")
			if i == 0 {
				freeze() // the first request created the buckets
			}
		}
		r := redeem("investor-one", bogus(99), true)
		e.want(t, r, 429, "QUOTA_EXCEEDED")
		if r.hdr.Get("Retry-After") == "" {
			t.Fatal("no Retry-After")
		}
		e.want(t, redeem("globex-admin", bogus(1), true), 401, "AUTH_REQUIRED") // another subject on the same address is not blocked
		for i := range pool.DefaultAuthFailPerAddr.Burst {
			e.want(t, e.do(t, "raw:garbage", "GET", "/v1/rooms", nil), 401, "AUTH_REQUIRED")
			if i == 0 {
				freeze()
			}
		}
		e.want(t, e.do(t, "raw:garbage", "GET", "/v1/rooms", nil), 429, "QUOTA_EXCEEDED")
		e.want(t, e.do(t, "raw:garbage", "GET", "/v1/me", nil), 429, "QUOTA_EXCEEDED")
		// a VALID token from the same (exhausted) address is never throttled by the
		// auth-failure bucket: failures cannot lock out users behind a shared NAT/proxy
		for range 3 {
			if st, _ := e.rawDo(srv.URL, e.token(t, "acme-admin"), "GET", "/v1/rooms", nil); st != 200 {
				t.Fatalf("valid token throttled by the auth-failure bucket: %d", st)
			}
		}
	})

	t.Run("invitation revocation", func(t *testing.T) {
		inv := e.do(t, "acme-admin", "POST", "/v1/rooms/"+roomID+"/invitations", map[string]any{"email": "nobody@example.test", "expires_in_hours": 1})
		e.want(t, inv, 201, "")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/invitations/"+inv.str("id")+"/revoke", nil), 200, "")
	})

	var nowait string
	t.Run("web app management routes (members, hold, retention, purge, guest expiry, listings, audit export)", func(t *testing.T) {
		nowait = exerciseManagementRoutes(t, e, acme, globex, dsID, roomID)
	})

	t.Run("audit: every mutation emitted a contract-valid audit.event in its tenant", func(t *testing.T) {
		c := jsonschema.NewCompiler()
		sch, err := c.Compile("../../../../packages/contracts/audit-event.schema.json")
		if err != nil {
			t.Fatal(err)
		}
		actions := map[string]int{}
		for _, tid := range []string{acme, globex, nowait} { // nowait: the due purge of the web-app routes
			err := e.sc.InTenant(ctx, e.app, tid, func(tx pgx.Tx) error {
				rows, err := tx.Query(ctx, `SELECT payload::text FROM bb.outbox WHERE kind = 'audit.event'`)
				if err != nil {
					return err
				}
				ps, err := pgx.CollectRows(rows, pgx.RowTo[string])
				for _, p := range ps {
					v, _ := jsonschema.UnmarshalJSON(strings.NewReader(p))
					if err := sch.Validate(v); err != nil {
						t.Errorf("invalid audit event %s: %v", p, err)
					}
					m := v.(map[string]any)
					if m["tenant_id"] != tid {
						t.Errorf("audit event of another tenant: %s", p)
					}
					if m["decision"] == "allow" {
						actions[m["action"].(string)]++
					}
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		// every mutating route of the router (pool.Service.MutatingActions), plus membership.create
		for _, a := range append(e.svc.MutatingActions(), "membership.create") {
			if actions[a] == 0 {
				t.Errorf("no %s audit event (have %v)", a, actions)
			}
		}
		if actions["invitation.redeem"] != 4 || actions["membership.create"] != 3 {
			t.Errorf("redeem/membership events %v (want 4 redemptions: investor-one, investor-two twice, globex; 3 memberships)", actions)
		}
	})

	t.Run("schema pool: every table is isolated at the database layer", func(t *testing.T) {
		rows, err := e.owner.Query(ctx, `SELECT c.relname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
			WHERE n.nspname = 'pool' AND c.relkind = 'r' AND c.relrowsecurity ORDER BY 1`)
		if err != nil {
			t.Fatal(err)
		}
		tables, _ := pgx.CollectRows(rows, pgx.RowTo[string])
		for _, tbl := range tables {
			var own, foreign int
			err := e.sc.InTenant(ctx, e.app, globex, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FILTER (WHERE tenant_id = $1), count(*) FILTER (WHERE tenant_id <> $1) FROM pool.%s`, tbl), globex).Scan(&own, &foreign)
			})
			if err != nil || foreign != 0 {
				t.Errorf("%s: globex scope sees %d foreign rows (err %v)", tbl, foreign, err)
			}
			var acmeRows int
			_ = e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM pool.%s`, tbl)).Scan(&acmeRows)
			})
			var unscoped int
			if err := e.app.QueryRow(ctx, fmt.Sprintf(`SELECT count(*) FROM pool.%s`, tbl)).Scan(&unscoped); err != nil || unscoped != 0 {
				t.Errorf("%s: unscoped app sees %d rows (err %v)", tbl, unscoped, err)
			}
			t.Logf("%-16s acme rows=%d, globex own=%d, foreign-visible-to-globex=%d", tbl, acmeRows, own, foreign)
		}
	})
}

// kindsOnly drops the detail of grant.create entries (the material digest):
// DATA-05 records every grant's creation in the ledger.
func kindsOnly(k []string) []string {
	for i, x := range k {
		if strings.HasPrefix(x, "grant.create:") {
			k[i] = "grant.create"
		}
	}
	return k
}

func sortedOf(v ...string) []string { slices.Sort(v); return v }

func sha256Of(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }
