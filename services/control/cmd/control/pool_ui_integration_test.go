//go:build integration

// Routes added for the web application (apps/datapool-web): member addition by
// account code, legal hold, retention extension, purge, guest expiry, the
// management listings and the audit export. Same harness as TestDataPoolE2E:
// real PostgreSQL, real ledger, every response validated against the contract.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/EyalWorkNow/blackbox/services/control/internal/kascap"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
)

func init() {
	// GET /v1/audit/events?format=csv: validate the text/csv body as a string.
	openapi3filter.RegisterBodyDecoder("text/csv", func(body io.Reader, _ http.Header, _ *openapi3.SchemaRef, _ openapi3filter.EncodingFn) (any, error) {
		b, err := io.ReadAll(body)
		return string(b), err
	})
}

// membershipIn returns user's membership id in tenant ("" if none).
func membershipIn(t *testing.T, e *e2e, user, tenant string) string {
	t.Helper()
	for _, m := range e.do(t, user, "GET", "/v1/me", nil).body["memberships"].([]any) {
		if mm := m.(map[string]any); mm["tenant_id"] == tenant {
			return mm["membership_id"].(string)
		}
	}
	return ""
}

func (e *e2e) newAsset(t *testing.T, user, ds, name string, extra map[string]any) map[string]any {
	t.Helper()
	b := map[string]any{"dataset_id": ds, "name": name, "content_type": "application/pdf", "provenance": map[string]any{"source": "manual"}}
	for k, v := range extra {
		b[k] = v
	}
	r := e.do(t, user, "POST", "/v1/assets", b)
	e.want(t, r, 201, "")
	return r.body
}

// provisionNoWait: a tenant whose tombstoned assets may be purged at once
// (tombstone_retention 0), with user as owner. Schema-owner fixture, like provision.
func (e *e2e) provisionNoWait(t *testing.T, user string) (tenant, ws string) {
	t.Helper()
	ctx := context.Background()
	tenant = randUUID()
	sp := e.spec(t, user, "owner")
	err := e.sc.InTenant(ctx, e.owner, tenant, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO bb.tenants(id, slug, product, tombstone_retention) VALUES ($1, $2, 'data_pool', '0 seconds')`, tenant, "nowait-"+tenant[:8]); err != nil {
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

// exerciseManagementRoutes runs inside TestDataPoolE2E (so its audit check
// covers these routes). It returns a third tenant in which a purge succeeded;
// afterwards acme-admin has two memberships and must select a tenant.
func exerciseManagementRoutes(t *testing.T, e *e2e, acme, globex, dsID, roomID string) string {
	ctx := context.Background()

	// ---- members by account code
	code := e.do(t, "outsider", "GET", "/v1/me", nil).str("account_code")
	if !strings.HasPrefix(code, "bbu1.") {
		t.Fatalf("account code %q", code)
	}
	forged := code[:len(code)-1] + map[bool]string{true: "1", false: "0"}[strings.HasSuffix(code, "0")]
	other := e.do(t, "acme-analyst", "GET", "/v1/me", nil).str("account_code")
	sub := strings.Split(other, ".")[1]
	add := func(user, code, role string) resp {
		if user != "acme-admin" {
			user += "+mfa" // step-up satisfied: the role check is what is tested
		}
		return e.do(t, user, "POST", "/v1/members", map[string]any{"account_code": code, "role": role, "display_name": "Outside auditor"})
	}
	e.want(t, add("acme-admin", forged, "auditor"), 400, "INVALID_REQUEST")
	e.want(t, add("acme-admin", "bbu1."+sub+".", "auditor"), 400, "INVALID_REQUEST") // a bare subject id is not a code
	e.want(t, add("acme-analyst", code, "auditor"), 403, "ACCESS_DENIED")
	e.want(t, add("acme-admin", code, "owner"), 400, "INVALID_REQUEST")
	e.want(t, add("acme-admin", code, "guest"), 400, "INVALID_REQUEST")
	m := add("acme-admin", code, "auditor")
	e.want(t, m, 201, "")
	if m.str("role") != "auditor" || m.str("status") != "active" {
		t.Fatalf("member %s", m.raw)
	}
	e.want(t, add("acme-admin", code, "member"), 409, "CONFLICT")
	e.want(t, add("acme-admin", other, "member"), 409, "CONFLICT") // already a member
	e.want(t, e.do(t, "outsider", "GET", "/v1/datasets", nil), 403, "ACCESS_DENIED")
	e.want(t, e.do(t, "outsider", "POST", "/v1/datasets", map[string]any{"workspace_id": dsID, "name": "x"}), 403, "ACCESS_DENIED")

	// ---- audit history and export: tenant-scoped, admins and auditors only
	j := e.do(t, "outsider", "GET", "/v1/audit/events?limit=500", nil)
	e.want(t, j, 200, "")
	acts := map[string]bool{}
	for _, ev := range j.items() {
		if ev["tenant_id"] != acme {
			t.Fatalf("foreign event in acme export: %v", ev)
		}
		acts[ev["action"].(string)] = true
	}
	if !acts["membership.add"] || !acts["room.publish"] {
		t.Fatalf("export lacks events: %v", acts)
	}
	csv := e.do(t, "acme-admin", "GET", "/v1/audit/events?format=csv&limit=500", nil)
	e.want(t, csv, 200, "")
	lines := strings.Split(strings.TrimSpace(string(csv.raw)), "\n")
	if lines[0] != "occurred_at,event_id,action,decision,reason_code,actor_type,actor_id,target_type,target_id,correlation_id" ||
		len(lines) != len(j.items())+1 || !strings.HasPrefix(csv.hdr.Get("Content-Type"), "text/csv") {
		t.Fatalf("csv: %d lines vs %d events, %q", len(lines), len(j.items()), lines[0])
	}
	if strings.Contains(string(csv.raw), "@") || strings.Contains(string(csv.raw), "bbi1_") {
		t.Fatal("csv export holds an email or a token")
	}
	e.want(t, e.do(t, "acme-analyst", "GET", "/v1/audit/events", nil), 403, "ACCESS_DENIED")
	e.want(t, e.do(t, "investor-one", "GET", "/v1/audit/events", nil, "X-BB-Tenant", acme), 403, "ACCESS_DENIED")
	e.want(t, e.do(t, "acme-admin", "GET", "/v1/audit/events?format=xml", nil), 400, "INVALID_REQUEST")
	for _, ev := range e.do(t, "globex-admin", "GET", "/v1/audit/events?limit=500", nil).items() {
		if ev["tenant_id"] != globex {
			t.Fatalf("acme event in globex export: %v", ev)
		}
	}

	// ---- search by name: escaped, tenant-scoped
	held := e.newAsset(t, "acme-admin", dsID, "Hold-Me-Board.pdf", nil)
	hid := held["id"].(string)
	if held["legal_hold"] != false || held["purge_after"] != nil {
		t.Fatalf("new asset %v", held)
	}
	if r := e.do(t, "acme-admin", "GET", "/v1/assets?q=hold-me", nil); r.body["total"].(float64) != 1 || r.items()[0]["id"] != hid {
		t.Fatalf("search: %s", r.raw)
	}
	for _, q := range []string{"%25", "_", "hold%25board"} { // LIKE metacharacters are literal
		if r := e.do(t, "acme-admin", "GET", "/v1/assets?q="+q, nil); r.body["total"].(float64) != 0 {
			t.Fatalf("q=%s matched %s", q, r.raw)
		}
	}
	if r := e.do(t, "globex-admin", "GET", "/v1/assets?q=hold-me", nil); r.body["total"].(float64) != 0 {
		t.Fatal("search crosses tenants")
	}
	if r := e.do(t, "acme-analyst", "GET", "/v1/assets?q=hold-me", nil); r.body["total"].(float64) != 0 {
		t.Fatal("search shows an asset the member may not see")
	}

	// ---- legal hold: ledgered, cannot be released here, blocks purge
	e.want(t, e.do(t, "acme-analyst+mfa", "POST", "/v1/assets/"+hid+"/legal-hold", nil), 403, "ACCESS_DENIED")
	e.want(t, e.do(t, "globex-admin+mfa", "POST", "/v1/assets/"+hid+"/legal-hold", nil), 404, "NOT_FOUND")
	h := e.do(t, "acme-admin", "POST", "/v1/assets/"+hid+"/legal-hold", nil)
	e.want(t, h, 200, "")
	if h.body["legal_hold"] != true {
		t.Fatalf("hold %s", h.raw)
	}
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+hid+"/legal-hold", nil), 409, "CONFLICT")
	ts := e.do(t, "acme-admin", "POST", "/v1/assets/"+hid+"/tombstone", nil)
	e.want(t, ts, 200, "")
	if ts.body["purge_after"] == nil {
		t.Fatalf("tombstone without purge_after: %s", ts.raw)
	}
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+hid+"/purge", nil), 409, "CONFLICT")
	if k := e.ledgerKinds(t, hid); !slices.Equal(k, []string{"asset.hold:on", "asset.tombstone"}) {
		t.Fatalf("hold ledger %v", k)
	}

	// ---- retention: extend only
	kept := e.newAsset(t, "acme-admin", dsID, "keep.pdf", map[string]any{"retention_until": "2031-06-30"})
	kid := kept["id"].(string)
	if kept["retention_until"] != "2031-06-30" {
		t.Fatalf("retention %v", kept)
	}
	x := e.do(t, "acme-admin", "POST", "/v1/assets/"+kid+"/retention", map[string]any{"retention_until": "2032-01-31"})
	e.want(t, x, 200, "")
	if x.str("retention_until") != "2032-01-31" {
		t.Fatalf("extend %s", x.raw)
	}
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+kid+"/retention", map[string]any{"retention_until": "2031-01-01"}), 409, "CONFLICT")
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+kid+"/retention", map[string]any{"retention_until": "2032-01-31"}), 409, "CONFLICT")
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+kid+"/retention", map[string]any{"retention_until": "soon"}), 400, "INVALID_REQUEST")
	e.want(t, e.do(t, "acme-analyst", "POST", "/v1/assets/"+kid+"/retention", map[string]any{"retention_until": "2033-01-01"}), 403, "ACCESS_DENIED")
	if k := e.ledgerKinds(t, kid); len(k) != 2 || !strings.HasPrefix(k[1], "asset.retention:") {
		t.Fatalf("retention ledger %v", k)
	}
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+kid+"/tombstone", nil), 409, "CONFLICT")

	// ---- purge before the tombstone window ends: refused (default 30 days)
	early := e.newAsset(t, "acme-admin", dsID, "early.pdf", nil)["id"].(string)
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+early+"/purge", nil), 409, "CONFLICT") // not tombstoned
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+early+"/tombstone", nil), 200, "")
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+early+"/purge", nil), 409, "CONFLICT") // not due

	// ---- asset grants listing
	analyst := membershipIn(t, e, "acme-analyst", acme)
	exp := time.Now().Add(time.Hour).UTC().Truncate(time.Second)
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+kid+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"metadata", "view"}, "expires_at": exp}), 201, "")
	gl := e.do(t, "acme-admin", "GET", "/v1/assets/"+kid+"/grants", nil)
	e.want(t, gl, 200, "")
	if len(gl.items()) != 1 || gl.items()[0]["membership_id"] != analyst || gl.items()[0]["expires_at"] == nil {
		t.Fatalf("grants %s", gl.raw)
	}
	e.want(t, e.do(t, "acme-analyst", "GET", "/v1/assets/"+kid+"/grants", nil), 403, "ACCESS_DENIED")
	e.want(t, e.do(t, "globex-admin", "GET", "/v1/assets/"+kid+"/grants", nil), 404, "NOT_FOUND")

	// ---- room guests, expiry (shorten only, ledgered), invitations
	inv1 := membershipIn(t, e, "investor-one", acme)
	guests := e.do(t, "acme-admin", "GET", "/v1/rooms/"+roomID+"/guests", nil)
	e.want(t, guests, 200, "")
	var grant string
	for _, g := range guests.items() {
		if g["membership_id"] == inv1 {
			grant = g["grant_id"].(string)
		}
	}
	if grant == "" {
		t.Fatalf("investor-one not listed: %s", guests.raw)
	}
	expiry := func(user string, at time.Time) resp {
		return e.do(t, user, "POST", "/v1/rooms/"+roomID+"/guests/"+inv1+"/expiry", map[string]any{"expires_at": at.UTC().Format(time.RFC3339)})
	}
	now := time.Now()
	e.want(t, expiry("acme-analyst", now.Add(2*time.Hour)), 403, "ACCESS_DENIED")
	e.want(t, expiry("globex-admin", now.Add(2*time.Hour)), 404, "NOT_FOUND")
	e.want(t, expiry("acme-admin", now.Add(-time.Minute)), 400, "INVALID_REQUEST")
	e.want(t, expiry("acme-admin", now.Add(2*time.Hour)), 200, "")
	e.want(t, expiry("acme-admin", now.Add(3*time.Hour)), 409, "CONFLICT") // lengthening is privileged
	e.want(t, expiry("acme-admin", now.Add(90*time.Minute)), 200, "")
	if k := e.ledgerKinds(t, grant); len(k) != 3 || !strings.HasPrefix(k[1], "grant.expiry:") || !strings.HasPrefix(k[2], "grant.expiry:") {
		t.Fatalf("expiry ledger %v", k)
	}
	e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID, nil, "X-BB-Tenant", acme), 200, "") // still inside the window
	e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+roomID+"/guests", nil, "X-BB-Tenant", acme), 403, "ACCESS_DENIED")
	il := e.do(t, "acme-admin", "GET", "/v1/rooms/"+roomID+"/invitations", nil)
	e.want(t, il, 200, "")
	states := map[string]int{}
	for _, i := range il.items() {
		states[i["status"].(string)]++
	}
	if states["redeemed"] == 0 || states["revoked"] == 0 || strings.Contains(string(il.raw), "bbi1_") {
		t.Fatalf("invitations %v %s", states, il.raw)
	}
	e.want(t, e.do(t, "globex-admin", "GET", "/v1/rooms/"+roomID+"/invitations", nil), 404, "NOT_FOUND")

	// the runtime role still cannot write any of it directly
	err := e.sc.InTenant(ctx, e.app, acme, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE bb.assets SET legal_hold = false WHERE id = $1`, hid)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "42501") {
		t.Fatalf("app released a hold directly: %v", err)
	}

	exerciseSecurityRoutes(t, e, acme, globex)

	// a purge that is due (tenant without a tombstone window)
	nw, ws := e.provisionNoWait(t, "acme-admin")
	sel := []string{"X-BB-Tenant", nw}
	d := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"}, sel...).str("id")
	a := e.do(t, "acme-admin", "POST", "/v1/assets", map[string]any{"dataset_id": d, "name": "old.pdf", "content_type": "application/pdf",
		"provenance": map[string]any{"source": "manual"}}, sel...).str("id")
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+a+"/tombstone", nil, sel...), 200, "")
	if p := e.do(t, "acme-admin", "POST", "/v1/assets/"+a+"/purge", nil, sel...); p.status != 200 || p.str("lifecycle") != "purged" {
		t.Fatalf("purge %d %s", p.status, p.raw)
	}
	// a protected upload + download in the same tenant (so the audit check sees those actions too)
	e.setupUploads(t)
	// the owner enables client-side encrypted (opaque) ingestion through the API
	e.want(t, e.do(t, "acme-admin+mfa", "PUT", "/v1/workspaces/"+ws+"/ingestion-mode", map[string]any{"mode": "opaque"}, sel...), 200, "")
	pa := e.do(t, "acme-admin", "POST", "/v1/assets", map[string]any{"dataset_id": d, "name": "p.pdf", "content_type": "application/pdf",
		"provenance": map[string]any{"source": "manual"}}, sel...).str("id")
	ct := container(t, nw, pa, randUUID(), testKAS, nil)
	sum := sha256.Sum256(ct)
	up := e.do(t, "acme-admin+desktop", "POST", "/v1/assets/"+pa+"/uploads", map[string]any{"size_bytes": len(ct), "sha256": hex.EncodeToString(sum[:]), "format": "tdf3-zip"}, sel...)
	e.want(t, up, 201, "")
	for _, x := range []struct {
		method, path, ctype string
		body                []byte
		want                int
	}{
		{"PUT", up.str("upload_url"), "application/vnd.blackbox+tdf", ct, 200},
		{"GET", "/v1/assets/" + pa + "/versions/latest/content", "", nil, 200},
	} {
		req, _ := http.NewRequest(x.method, e.srv.URL+x.path, bytes.NewReader(x.body))
		req.Header.Set("Authorization", "Bearer "+e.token(t, "acme-admin+desktop"))
		req.Header.Set("X-BB-Tenant", nw)
		if x.ctype != "" {
			req.Header.Set("Content-Type", x.ctype)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != x.want {
			t.Fatalf("%s %s: %d", x.method, x.path, res.StatusCode)
		}
	}
	relayOnce(t, e, acme, membershipIn(t, e, "acme-analyst", acme)) // device approval relay (POST /v1/devices/{id}/state/{state})
	return nw
}

// Purge that is due succeeds and the asset disappears; a guest whose access
// expired loses the room; an admin cannot add another admin.
func TestPoolUIPurgeExpiryAndRoles(t *testing.T) {
	e := setupE2E(t)
	tenant, ws := e.provisionNoWait(t, "acme-admin")
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"}).str("id")

	t.Run("purge when due; legal hold blocks it", func(t *testing.T) {
		a := e.newAsset(t, "acme-admin", ds, "old.pdf", nil)["id"].(string)
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+a+"/tombstone", nil), 200, "")
		p := e.do(t, "acme-admin", "POST", "/v1/assets/"+a+"/purge", nil)
		e.want(t, p, 200, "")
		if p.str("lifecycle") != "purged" {
			t.Fatalf("purge %s", p.raw)
		}
		e.want(t, e.do(t, "acme-admin", "GET", "/v1/assets/"+a, nil), 404, "NOT_FOUND")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+a+"/restore", nil), 404, "NOT_FOUND")
		if k := e.ledgerKinds(t, a); !slices.Equal(k, []string{"asset.tombstone", "asset.purge"}) {
			t.Fatalf("purge ledger %v", k)
		}
		b := e.newAsset(t, "acme-admin", ds, "held.pdf", nil)["id"].(string)
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+b+"/legal-hold", nil), 200, "")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+b+"/tombstone", nil), 200, "")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+b+"/purge", nil), 409, "CONFLICT")
		if r := e.do(t, "acme-admin", "GET", "/v1/assets/"+b, nil); r.str("lifecycle") != "tombstoned" {
			t.Fatalf("held asset %s", r.raw)
		}
	})

	t.Run("guest access ends at its expiry", func(t *testing.T) {
		room := e.do(t, "acme-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": ws, "name": "r", "template": "empty", "nda_required": false}).str("id")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+room+"/publish", nil), 200, "")
		inv := e.do(t, "acme-admin", "POST", "/v1/rooms/"+room+"/invitations", map[string]any{"email": testUsers["investor-one"], "expires_in_hours": 1})
		e.want(t, inv, 201, "")
		e.want(t, e.do(t, "investor-one", "POST", "/v1/invitations/redeem", map[string]any{"token": inv.str("token"), "accept_nda": true}), 200, "")
		mem := membershipIn(t, e, "investor-one", tenant)
		e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+room, nil), 200, "")
		at := time.Now().Add(20 * time.Second) // slack for a loaded machine
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+room+"/guests/"+mem+"/expiry", map[string]any{"expires_at": at.UTC().Format(time.RFC3339Nano)}), 200, "")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+room+"/guests/"+mem+"/expiry", map[string]any{"expires_at": at.Add(time.Hour).UTC().Format(time.RFC3339)}), 409, "CONFLICT")
		time.Sleep(time.Until(at) + time.Second)
		e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+room, nil), 404, "NOT_FOUND")
		e.want(t, e.do(t, "investor-one", "GET", "/v1/rooms/"+room+"/documents", nil), 404, "NOT_FOUND")
		if l := e.do(t, "investor-one", "GET", "/v1/rooms", nil); len(l.items()) != 0 {
			t.Fatalf("expired guest lists %s", l.raw)
		}
		g := e.do(t, "acme-admin", "GET", "/v1/rooms/"+room+"/guests", nil)
		if len(g.items()) != 1 || g.items()[0]["expired"] != true {
			t.Fatalf("guests %s", g.raw)
		}
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+room+"/guests/"+mem+"/expiry", map[string]any{"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)}), 404, "NOT_FOUND")
	})

	t.Run("search escapes LIKE metacharacters; audit history is for admins and auditors", func(t *testing.T) {
		e.newAsset(t, "acme-admin", ds, "plain.pdf", nil)
		for q, want := range map[string]float64{"plain": 1, "%25": 0, "_": 0, "p%25n": 0} {
			if r := e.do(t, "acme-admin", "GET", "/v1/assets?q="+q, nil); r.body["total"].(float64) != want {
				t.Errorf("q=%s: %s", q, r.raw)
			}
		}
		e.want(t, e.do(t, "acme-admin", "GET", "/v1/audit/events", nil), 200, "")
		code := e.do(t, "outsider", "GET", "/v1/me", nil).str("account_code")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/members", map[string]any{"account_code": code, "role": "member", "display_name": "m"}), 201, "")
		e.want(t, e.do(t, "outsider", "GET", "/v1/audit/events", nil), 403, "ACCESS_DENIED")
	})

	t.Run("step-up: destructive and privilege-granting actions need a recent MFA", func(t *testing.T) {
		pwdOnly := "raw:" + e.local.mint(t, e.local.key, "acme-admin", map[string]any{"amr": []string{"pwd"}})
		a := e.newAsset(t, "acme-admin", ds, "stepup.pdf", nil)["id"].(string)
		other := membershipIn(t, e, "outsider", tenant) // added as a member by the previous subtest
		room := e.do(t, "acme-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": ws, "name": "s", "template": "empty", "nda_required": false}).str("id")
		for _, c := range []struct {
			path string
			body any
		}{
			{"/v1/assets/" + a + "/legal-hold", nil}, {"/v1/assets/" + a + "/purge", nil}, {"/v1/security/kill", map[string]any{}},
			{"/v1/assets/" + a + "/retention", map[string]any{"retention_until": "2040-01-01"}},
			{"/v1/members", map[string]any{"account_code": e.do(t, "investor-two", "GET", "/v1/me", nil).str("account_code"), "role": "member", "display_name": "x"}},
			{"/v1/assets/" + a + "/grants", map[string]any{"membership_id": other, "actions": []string{"metadata"}}},
			{"/v1/rooms/" + room + "/invitations", map[string]any{"email": "someone@example.test", "expires_in_hours": 1}},
			{"/v1/members/" + other + "/remove", nil},
		} {
			r := e.do(t, pwdOnly, "POST", c.path, c.body)
			if r.status != 401 || !strings.Contains(r.hdr.Get("WWW-Authenticate"), "insufficient_user_authentication") {
				t.Errorf("%s without MFA: %d %q", c.path, r.status, r.hdr.Get("WWW-Authenticate"))
			}
		}
		e.want(t, e.do(t, pwdOnly, "GET", "/v1/assets/"+a, nil), 200, "") // reads need no step-up
		// the role check still comes first: a member without MFA is ACCESS_DENIED (and audited), not challenged
		e.want(t, e.do(t, "outsider", "POST", "/v1/assets/"+a+"/legal-hold", nil), 403, "ACCESS_DENIED")
		// DPoP deployments get the challenge in the DPoP scheme
		e.svc.DPoP = &pool.DPoP{PublicURL: e.srv.URL, Replay: kascap.NewReplay(), MaxAge: time.Minute, Skew: 5 * time.Second}
		defer func() { e.svc.DPoP = nil }()
		k := dpopKey(t)
		bound := e.local.mint(t, e.local.key, "acme-admin", map[string]any{"amr": []string{"pwd"}, "typ": "DPoP", "cnf": map[string]any{"jkt": jktOf(k)}})
		req, _ := http.NewRequest("POST", e.srv.URL+"/v1/assets/"+a+"/legal-hold", nil)
		req.Header.Set("Authorization", "DPoP "+bound)
		req.Header.Set("DPoP", dpopProof(t, k, "POST", e.srv.URL+"/v1/assets/"+a+"/legal-hold", bound))
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if ch := res.Header.Get("WWW-Authenticate"); res.StatusCode != 401 || !strings.HasPrefix(ch, "DPoP ") || !strings.Contains(ch, "insufficient_user_authentication") {
			t.Fatalf("DPoP step-up challenge: %d %q", res.StatusCode, ch)
		}
	})

	t.Run("only an owner adds an admin", func(t *testing.T) {
		code := e.do(t, "acme-analyst", "GET", "/v1/me", nil).str("account_code")
		r := e.do(t, "acme-admin", "POST", "/v1/members", map[string]any{"account_code": code, "role": "admin", "display_name": "second admin"})
		e.want(t, r, 201, "")
		code2 := e.do(t, "globex-admin", "GET", "/v1/me", nil).str("account_code")
		e.want(t, e.do(t, "acme-analyst+mfa", "POST", "/v1/members", map[string]any{"account_code": code2, "role": "admin", "display_name": "x"}), 403, "ACCESS_DENIED")
		e.want(t, e.do(t, "acme-analyst+mfa", "POST", "/v1/members", map[string]any{"account_code": code2, "role": "member", "display_name": "x"}), 201, "")
	})
}

// exerciseSecurityRoutes: the admin console routes (tenant overview, devices
// through the ledger, policies, Supervisor kill switch and audit chain).
func exerciseSecurityRoutes(t *testing.T, e *e2e, acme, globex string) {
	ctx := context.Background()
	ov := e.do(t, "acme-admin", "GET", "/v1/security/overview", nil)
	e.want(t, ov, 200, "")
	if ov.body["authz_ready"] != true || ov.body["tenant"].(map[string]any)["id"] != acme || ov.str("rollback_anchor") != map[bool]string{true: "disabled-dev-only", false: "ok"}[e.svc.Life.DisableAnchor] {
		t.Fatalf("overview %s", ov.raw)
	}
	e.want(t, e.do(t, "outsider", "GET", "/v1/security/overview", nil), 200, "") // auditor reads
	e.want(t, e.do(t, "acme-analyst", "GET", "/v1/security/overview", nil), 403, "ACCESS_DENIED")
	e.want(t, e.do(t, "acme-admin", "GET", "/v1/policies", nil), 200, "")
	e.want(t, e.do(t, "outsider", "GET", "/v1/policies", nil), 403, "ACCESS_DENIED")

	// devices: read only here (state changes are the device authority's, #34);
	// enrolment itself is the desktop path (Lifecycle.EnrollDevice)
	analyst := membershipIn(t, e, "acme-analyst", acme)
	dev, st, err := e.svc.Life.EnrollDevice(ctx, acme, analyst, []byte(`{"crv":"P-256","kty":"EC","x":"`+mustRand(16)+`","y":"`+mustRand(16)+`"}`))
	if err != nil || st != "pending" {
		t.Fatalf("enroll: %v %s", err, st)
	}
	if l := e.do(t, "acme-admin", "GET", "/v1/devices", nil); len(l.items()) != 1 || l.items()[0]["id"] != dev || l.items()[0]["key_thumbprint"] == "" {
		t.Fatalf("devices %s", l.raw)
	}
	e.want(t, e.do(t, "acme-analyst", "GET", "/v1/devices", nil), 403, "ACCESS_DENIED")
	e.want(t, e.do(t, "acme-admin+mfa", "POST", "/v1/devices/"+dev+"/state", map[string]any{"state": "approved"}), 404, "NOT_FOUND") // no second path
	if e.do(t, "globex-admin", "GET", "/v1/devices", nil).items() != nil {
		t.Fatal("globex sees acme devices")
	}

	// Supervisor kill switch through the tenant-bound role (migration 0202).
	// Not bound yet: the kill role's BB403 is a deployment gap, answered as DEPENDENCY_UNAVAILABLE
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/security/kill", map[string]any{}), 503, "DEPENDENCY_UNAVAILABLE")
	// The operator binds the API's kill/audit roles to acme and globex.
	for _, tid := range []string{acme, globex} {
		for k, kind := range map[supervisor.Role]string{supervisor.RoleTenantKill: "kill", supervisor.RoleTenantAudit: "audit"} {
			if _, err := e.supPools[2].Exec(ctx, `SELECT sup.bind_tenant_role($1, $2, $3)`, e.supRoles[k], tid, kind); err != nil {
				t.Fatal(err)
			}
		}
	}
	e.want(t, e.do(t, "acme-analyst+mfa", "POST", "/v1/security/kill", map[string]any{"subject": "agent-7"}), 403, "ACCESS_DENIED")
	e.want(t, e.do(t, "outsider+mfa", "POST", "/v1/security/kill", map[string]any{}), 403, "ACCESS_DENIED") // auditor
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/security/kill", map[string]any{"subject": "bad subject"}), 400, "INVALID_REQUEST")
	k := e.do(t, "acme-admin", "POST", "/v1/security/kill", map[string]any{"subject": "agent-7"})
	e.want(t, k, 200, "")
	var killed int
	if err := e.owner.QueryRow(ctx, `SELECT count(*)::int FROM sup.agent_state WHERE tenant_id = $1 AND subject = 'agent-7' AND killed_at IS NOT NULL`, acme).Scan(&killed); err != nil || killed != 1 {
		t.Fatalf("kill not in effect: %d %v", killed, err)
	}
	var actor string
	if err := e.owner.QueryRow(ctx, `SELECT convert_from(payload, 'UTF8')::jsonb #>> '{detail,actor}' FROM sup.audit WHERE tenant_id = $1 AND seq = $2`,
		acme, int64(k.body["audit_seq"].(float64))).Scan(&actor); err != nil || actor != membershipIn(t, e, "acme-admin", acme) {
		t.Fatalf("kill actor in sup.audit: %q %v", actor, err)
	}
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/security/unkill", map[string]any{"subject": "agent-7"}), 404, "NOT_FOUND") // not offered
	e.want(t, e.do(t, "globex-admin+mfa", "POST", "/v1/security/kill", map[string]any{}), 200, "")                          // globex kills globex
	var acmeTenantKilled int
	if err := e.owner.QueryRow(ctx, `SELECT count(*)::int FROM sup.tenant_state WHERE tenant_id = $1 AND killed_at IS NOT NULL`, acme).Scan(&acmeTenantKilled); err != nil || acmeTenantKilled != 0 {
		t.Fatalf("globex's kill reached acme: %d %v", acmeTenantKilled, err)
	}
	au := e.do(t, "outsider", "GET", "/v1/security/agent-audit", nil)
	e.want(t, au, 200, "")
	if au.body["verified"] != true || au.body["entries"].(float64) < 2 {
		t.Fatalf("agent audit %s", au.raw)
	}
	// newest first, non-secret fields only; the kill names its actor
	recent := au.body["recent"].([]any)
	if first := recent[0].(map[string]any); first["kind"] != "kill" || first["actor"] != membershipIn(t, e, "acme-admin", acme) {
		t.Fatalf("newest agent event %v", first)
	}
	if strings.Contains(string(au.raw), "payload") || strings.Contains(string(au.raw), "bbcap") {
		t.Fatalf("agent audit exposes payloads: %s", au.raw)
	}
	e.want(t, e.do(t, "acme-analyst", "GET", "/v1/security/agent-audit", nil), 403, "ACCESS_DENIED")
	// regression: no Supervisor audit role configured is a state (200, configured=false), not an outage
	sup := e.svc.Sup
	e.svc.Sup = nil
	nc := e.do(t, "acme-admin", "GET", "/v1/security/agent-audit", nil)
	e.svc.Sup = sup
	if nc.status != 200 || nc.body["configured"] != false {
		t.Fatalf("agent audit without a Supervisor audit role: %d %s", nc.status, nc.raw)
	}

	// The API's roles have exactly their one function: nothing broader, no other tenant.
	killP, auditP := e.supPools[0], e.supPools[1]
	other := randUUID()
	for name, q := range map[string]struct {
		p   *pgxpool.Pool
		sql string
	}{
		"register approver": {killP, `SELECT sup.register_approver('` + acme + `', 'k', 'x', decode(repeat('00', 32), 'hex'))`},
		"bind enforcer":     {killP, `SELECT sup.bind_enforcer('x', '` + acme + `')`},
		"bind tenant role":  {killP, `SELECT sup.bind_tenant_role('x', '` + other + `', 'kill')`},
		"unkill":            {killP, `SELECT sup.unkill('` + acme + `', 'agent-7')`},
		"global kill":       {killP, `SELECT sup.kill('` + other + `', NULL)`},
		"revoke all":        {killP, `SELECT sup.revoke_all('` + acme + `', NULL)`},
		"read audit table":  {auditP, `SELECT count(*) FROM sup.audit`},
		"audit role kills":  {auditP, `SELECT sup.tenant_kill('` + acme + `', NULL, '` + acme + `')`},
	} {
		if _, err := q.p.Exec(ctx, q.sql); err == nil || !strings.Contains(err.Error(), "42501") {
			t.Errorf("%s: %v (want 42501)", name, err)
		}
	}
	if _, err := killP.Exec(ctx, `SELECT sup.tenant_kill($1, NULL, $2)`, other, other); err == nil || !strings.Contains(err.Error(), "BB403") {
		t.Errorf("kill of an unbound tenant: %v", err)
	}
	if _, err := auditP.Exec(ctx, `SELECT * FROM sup.tenant_audit($1, 10)`, other); err == nil || !strings.Contains(err.Error(), "BB403") {
		t.Errorf("audit of an unbound tenant: %v", err)
	}
	// startup check: the tenant roles pass, the global admin/auditor roles are refused
	for i, want := range []struct {
		kind string
		ok   bool
	}{{"kill", true}, {"audit", true}, {"kill", false}, {"audit", false}} {
		err := pool.CheckSupervisorRole(ctx, e.supPools[i], want.kind)
		if (err == nil) != want.ok {
			t.Errorf("CheckSupervisorRole(pool %d, %s): %v", i, want.kind, err)
		}
	}
	if pool.CheckSupervisorRole(ctx, e.supPools[0], "audit") == nil || pool.CheckSupervisorRole(ctx, e.supPools[1], "kill") == nil {
		t.Error("a role passed the check for the other function")
	}
	// a kill role that is a member of any other role is refused
	if _, err := e.super.Exec(ctx, `GRANT `+e.supRoles[supervisor.RoleTenantAudit]+` TO `+e.supRoles[supervisor.RoleTenantKill]); err != nil {
		t.Fatal(err)
	}
	if err := pool.CheckSupervisorRole(ctx, e.supPools[0], "kill"); err == nil || !strings.Contains(err.Error(), "role membership") {
		t.Errorf("kill role with a role membership passed the startup check: %v", err)
	}
	if _, err := e.super.Exec(ctx, `REVOKE `+e.supRoles[supervisor.RoleTenantAudit]+` FROM `+e.supRoles[supervisor.RoleTenantKill]); err != nil {
		t.Fatal(err)
	}
	// a kill role that ALSO got one broader function (here unkill) is refused
	if _, err := e.owner.Exec(ctx, `GRANT EXECUTE ON FUNCTION sup.unkill(uuid, text) TO `+e.supRoles[supervisor.RoleTenantKill]); err != nil {
		t.Fatal(err)
	}
	if err := pool.CheckSupervisorRole(ctx, e.supPools[0], "kill"); err == nil || !strings.Contains(err.Error(), "sup.unkill") {
		t.Errorf("kill role with unkill passed the startup check: %v", err)
	}
	if _, err := e.owner.Exec(ctx, `REVOKE EXECUTE ON FUNCTION sup.unkill(uuid, text) FROM `+e.supRoles[supervisor.RoleTenantKill]); err != nil {
		t.Fatal(err)
	}
	if pool.CheckSupervisorRole(ctx, e.owner, "kill") == nil {
		t.Error("the schema owner passed the startup check")
	}
	// the chain check runs in the database: an edited entry is reported (owner tampering, trigger disabled)
	if _, err := e.owner.Exec(ctx, `ALTER TABLE sup.audit DISABLE TRIGGER audit_immutable`); err != nil {
		t.Fatal(err)
	}
	if _, err := e.owner.Exec(ctx, `UPDATE sup.audit SET payload = payload || '\x20'::bytea WHERE tenant_id = $1 AND seq = 0`, acme); err != nil {
		t.Fatal(err)
	}
	if _, err := e.owner.Exec(ctx, `ALTER TABLE sup.audit ENABLE TRIGGER audit_immutable`); err != nil {
		t.Fatal(err)
	}
	if tam := e.do(t, "acme-admin", "GET", "/v1/security/agent-audit", nil); tam.body["verified"] != false || !strings.Contains(tam.str("error"), "seq 0") {
		t.Fatalf("tampered chain reported as %s", tam.raw)
	}
}
