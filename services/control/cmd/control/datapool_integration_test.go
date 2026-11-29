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
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

var testUsers = map[string]string{
	"acme-admin":   "acme-admin@example.test",
	"acme-analyst": "acme-analyst@example.test",
	"globex-admin": "globex-admin@example.test",
	"investor-one": "investor-one@example.test",
	"investor-two": "investor-two@example.test",
	"outsider":     "outsider@example.test",
}

type e2e struct {
	idp       testIdP
	local     *localIdP // nil with Keycloak
	srv       *httptest.Server
	owner     *pgxpool.Pool
	app       *pgxpool.Pool
	sc        db.Scoper
	router    routers.Router
	errSchema *openapi3.Schema
	appRole   string
	tokens    map[string]string
}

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
	e := &e2e{tokens: map[string]string{}}
	ownerRole, appRole, dbName := "bb_mig_"+mustRand(4), "bb_app_"+mustRand(4), "bb_e2e_"+mustRand(6)
	ownerPass, appPass := mustRand(16), mustRand(16)
	e.appRole = appRole
	for _, s := range []string{
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", ownerRole, ownerPass),
		fmt.Sprintf("CREATE ROLE %s LOGIN PASSWORD '%s' NOSUPERUSER NOBYPASSRLS NOCREATEDB NOCREATEROLE", appRole, appPass),
		fmt.Sprintf("CREATE DATABASE %s OWNER %s", dbName, ownerRole),
	} {
		if _, err := super.Exec(ctx, s); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		_, _ = super.Exec(ctx, "DROP DATABASE IF EXISTS "+dbName+" WITH (FORCE)")
		_, _ = super.Exec(ctx, "DROP ROLE IF EXISTS "+appRole)
		_, _ = super.Exec(ctx, "DROP ROLE IF EXISTS "+ownerRole)
		super.Close(ctx)
	})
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
	if err := db.SetScopeKey(ctx, oc, key); err != nil {
		t.Fatal(err)
	}
	e.sc = db.Scoper{Key: key, TTL: 30 * time.Second}
	if e.owner, err = pgxpool.New(ctx, pgURL(t, dsn, dbName, ownerRole, ownerPass)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.owner.Close)
	if e.app, err = db.NewPool(ctx, pgURL(t, dsn, dbName, appRole, appPass)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(e.app.Close)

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
	svc := &pool.Service{DB: e.app, Scoper: e.sc, Verifier: v, CursorKey: subKey(key, "cursor"), Log: slog.New(slog.NewTextHandler(os.Stderr, nil))}
	e.srv = httptest.NewServer(Routes(quiet, svc.Register))
	t.Cleanup(e.srv.Close)

	doc := loadSpec(t)
	doc.Servers = openapi3.Servers{{URL: e.srv.URL + "/v1"}}
	if e.router, err = gorillamux.NewRouter(doc); err != nil {
		t.Fatal(err)
	}
	e.errSchema = doc.Components.Schemas["Error"].Value
	return e
}

func (e *e2e) token(t *testing.T, user string) string {
	if tok, ok := e.tokens[user]; ok {
		return tok
	}
	tok := e.idp.Token(t, user)
	e.tokens[user] = tok
	return tok
}

type resp struct {
	status int
	body   map[string]any
	raw    []byte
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
	out := resp{status: res.StatusCode, raw: raw}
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

// provision creates a tenant with one workspace and an owner membership: the
// IAM provisioning path (out of scope here), done as the schema owner.
func (e *e2e) provision(t *testing.T, slug, admin string) (tenant, ws string) {
	ctx := context.Background()
	tenant = randUUID()
	sub := e.subject(t, admin)
	err := e.sc.InTenant(ctx, e.owner, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO bb.tenants(id, slug, product) VALUES ($1, $2, 'data_pool')`, tenant, slug); err != nil {
			return err
		}
		if err := tx.QueryRow(ctx, `INSERT INTO bb.workspaces(tenant_id, name) VALUES ($1, 'main') RETURNING id::text`, tenant).Scan(&ws); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO bb.memberships(tenant_id, subject_id, role, display_name) VALUES ($1, $2, 'owner', $3)`, tenant, sub, admin)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return tenant, ws
}

func (e *e2e) addMember(t *testing.T, tenant, user, role string) string {
	ctx := context.Background()
	var id string
	err := e.sc.InTenant(ctx, e.owner, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `INSERT INTO bb.memberships(tenant_id, subject_id, role, display_name) VALUES ($1, $2, $3, $4) RETURNING id::text`,
			tenant, e.subject(t, user), role, user).Scan(&id)
	})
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
	a4 := mkAsset("acme-analyst", "model.xlsx", "internal", []string{"finance"})
	g := e.do(t, "acme-admin", "POST", "/v1/assets/"+a1+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"metadata"}})
	e.want(t, g, 201, "")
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
		e.want(t, redeem("investor-two", tok1, true), 404, "NOT_FOUND") // second real user, verified, other email
		e.want(t, redeem("outsider", tok1, true), 404, "NOT_FOUND")
		e.want(t, redeem("globex-admin", tok1, true), 404, "NOT_FOUND")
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
	e.want(t, redeem("investor-two", tok2, true), 200, "")
	groom := e.do(t, "globex-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": globexWS, "name": "Globex seed room", "template": "empty", "nda_required": false})
	e.want(t, groom, 201, "")
	e.want(t, e.do(t, "globex-admin", "POST", "/v1/rooms/"+groom.str("id")+"/publish", nil), 200, "")
	tok3 := invite(t, "globex-admin", groom.str("id"), "investor-one@example.test")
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

	t.Run("audit: every mutation emitted a contract-valid audit.event in its tenant", func(t *testing.T) {
		c := jsonschema.NewCompiler()
		sch, err := c.Compile("../../../../packages/contracts/audit-event.schema.json")
		if err != nil {
			t.Fatal(err)
		}
		actions := map[string]int{}
		for _, tid := range []string{acme, globex} {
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
					actions[m["action"].(string)]++
				}
				return err
			})
			if err != nil {
				t.Fatal(err)
			}
		}
		for _, a := range []string{"asset.create", "grant.create", "grant.revoke", "room.create", "room.publish", "invitation.create", "invitation.redeem", "membership.create", "question.create", "answer.approve"} {
			if actions[a] == 0 {
				t.Errorf("no %s audit event (have %v)", a, actions)
			}
		}
		if actions["invitation.redeem"] != 3 || actions["membership.create"] != 3 {
			t.Errorf("redeem/membership events %v (want 3 each: two acme guests, one globex)", actions)
		}
	})

	t.Run("schema pool catalog: RLS, guards, privileges, pinned search_path", func(t *testing.T) { poolCatalog(t, e) })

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

func poolCatalog(t *testing.T, e *e2e) {
	ctx := context.Background()
	rows, err := e.owner.Query(ctx, `SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity,
		EXISTS (SELECT 1 FROM pg_policy p WHERE p.polrelid = c.oid AND NOT p.polpermissive),
		has_table_privilege($1, c.oid, 'DELETE'), has_table_privilege($1, c.oid, 'TRUNCATE'),
		has_table_privilege($1, c.oid, 'SELECT') OR has_any_column_privilege($1, c.oid, 'SELECT'),
		EXISTS (SELECT 1 FROM pg_trigger g WHERE g.tgrelid = c.oid AND (g.tgtype & 32) <> 0 AND g.tgenabled <> 'D')
		FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace WHERE n.nspname = 'pool' AND c.relkind = 'r' ORDER BY 1`, e.appRole)
	if err != nil {
		t.Fatal(err)
	}
	type tbl struct {
		name                                              string
		rls, force, restrictive, del, tr, sel, truncGuard bool
	}
	ts, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (tbl, error) {
		var x tbl
		return x, r.Scan(&x.name, &x.rls, &x.force, &x.restrictive, &x.del, &x.tr, &x.sel, &x.truncGuard)
	})
	if err != nil || len(ts) != 12 {
		t.Fatalf("pool tables %d (new table needs RLS review): %v", len(ts), err)
	}
	for _, x := range ts {
		if x.del || x.tr || !x.truncGuard {
			t.Errorf("%s: app DELETE=%v TRUNCATE=%v truncate-guard=%v", x.name, x.del, x.tr, x.truncGuard)
		}
		switch x.name {
		case "invitation_tokens", "subject_tenants":
			if x.sel || x.rls {
				t.Errorf("%s: global index must be unreadable by the app (select=%v rls=%v)", x.name, x.sel, x.rls)
			}
		default:
			if !x.rls || !x.force || !x.restrictive {
				t.Errorf("%s: rls=%v force=%v restrictive=%v", x.name, x.rls, x.force, x.restrictive)
			}
		}
	}
	frows, err := e.owner.Query(ctx, `SELECT p.oid::regprocedure::text, p.prosecdef, has_function_privilege($1, p.oid, 'EXECUTE'),
		coalesce((SELECT c FROM unnest(p.proconfig) c WHERE c LIKE 'search_path=%'), '')
		FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = 'pool'`, e.appRole)
	if err != nil {
		t.Fatal(err)
	}
	allowed := []string{"pool.subject_tenant_ids(uuid)", "pool.redeem_invitation(bytea,uuid,text,boolean,boolean,text)"}
	for frows.Next() {
		var name, sp string
		var def, exec bool
		if err := frows.Scan(&name, &def, &exec, &sp); err != nil {
			t.Fatal(err)
		}
		if sp != "search_path=pg_catalog, pg_temp" {
			t.Errorf("%s: search_path %q", name, sp)
		}
		if def && exec && !slices.Contains(allowed, name) {
			t.Errorf("app may execute SECURITY DEFINER %s", name)
		}
	}
	frows.Close()
}

func sortedOf(v ...string) []string { slices.Sort(v); return v }

func sha256Of(s string) []byte { h := sha256.Sum256([]byte(s)); return h[:] }
