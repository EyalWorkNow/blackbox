// Command demoseed is the DEV-ONLY synthetic-data seed of `make demo-up` (infra/dev/full/seed-demo.sh).
// It creates three fictional companies (Acme, Globex, Initech) with people, documents, grants,
// data rooms, invitations and activity:
//   - people: Keycloak users created through the admin API (synthetic names, @example.test, random
//     per-machine passwords; TOTP for owners, admins and investors), appended to the stack's
//     CREDENTIALS file;
//   - companies: tenant + workspace rows and the owner's membership THROUGH THE LEDGER
//     (db.Lifecycle.CreateMembershipTx), adoption windows closed, the console's Supervisor roles bound;
//   - each company's workspace switched to encrypted (desktop) uploads by its owner through the API;
//   - everything else through the REAL control API handlers (pool.Service) served in this process
//     against the stack's database and ledger: each request is authenticated as the seeded person
//     (their Keycloak subject; a seed-only verifier stands in for the token, because the realm's
//     clients allow no password grant), so memberships, grants, rooms, invitations and audit events
//     are written by the same code paths as in production, never by SQL.
//
// Inputs: the environment exported by seed-demo.sh from DEMO_ENV_FILE and DEMO_ENT_ENV. Not a production tool.
package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/base32"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, "demoseed:", err)
		os.Exit(1)
	}
}

type person struct {
	user, name, role string // role in their company; "investor" = guest via invitation
	mfa              bool
	pass, otp, sub   string
}

type company struct{ slug, name string }

var companies = []company{{"acme", "Acme Holdings"}, {"globex", "Globex Analytics"}, {"initech", "Initech Software"}}

func env(k string) string { return os.Getenv(k) }

func rnd(n int) string {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)[:n]
}

// devLoopback refuses anything but a dev/test run against a database on this machine.
func devLoopback(env, addr string) error {
	if env != "dev" && env != "test" {
		return errors.New("BLACKBOX_ENV must be dev or test (this is a demo-only tool)")
	}
	h, _, err := net.SplitHostPort(addr)
	// literal "localhost" too: the stack's database certificate names localhost only (no IP SANs)
	if ip := net.ParseIP(h); err != nil || (h != "localhost" && (ip == nil || !ip.IsLoopback())) {
		return fmt.Errorf("DEMO_DB_ADDR %q must be localhost or a loopback IP, with a port (this is a demo-only tool)", addr)
	}
	return nil
}

func run(ctx context.Context) error {
	if err := devLoopback(env("BLACKBOX_ENV"), env("DEMO_DB_ADDR")); err != nil {
		return err
	}
	for _, k := range []string{"DEMO_IDP_ISSUER", "DEMO_CA_FILE", "DEMO_DB_CA_FILE", "DEMO_KC_ADMIN_URL", "DEMO_KC_ADMIN_USER", "DEMO_KC_ADMIN_PASSWORD",
		"DEMO_DB_ADDR", "DEMO_OWNER_DB_PASSWORD", "DEMO_LEDGER_WRITER_PASSWORD", "DEMO_SCOPE_KEY_FILE", "DEMO_CREDENTIALS",
		"BB_APP_DB_PASSWORD", "BB_ENT_DB_PASSWORD", "BB_LEDGER_STATE_KEY"} {
		if env(k) == "" {
			return fmt.Errorf("%s is required", k)
		}
	}
	var err error
	roots := x509.NewCertPool() // the browser-facing TLS CA (Keycloak); the internal CA as well
	for _, f := range []string{env("DEMO_CA_FILE"), env("DEMO_DB_CA_FILE")} {
		caPEM, err := os.ReadFile(f)
		if err != nil {
			return err
		}
		if !roots.AppendCertsFromPEM(caPEM) {
			return fmt.Errorf("%s: no certificate", f)
		}
	}
	hc := &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}}}

	// ---- people (Keycloak admin API)
	var people []*person
	for _, c := range companies {
		people = append(people,
			&person{user: c.slug + "-owner", name: "Owner of " + c.name, role: "owner", mfa: true},
			&person{user: c.slug + "-admin", name: c.name + " administrator", role: "admin", mfa: true},
			&person{user: c.slug + "-analyst", name: c.name + " analyst", role: "member"},
			&person{user: c.slug + "-counsel", name: c.name + " counsel", role: "member"},
			&person{user: c.slug + "-auditor", name: c.name + " auditor", role: "auditor"})
	}
	for i := 1; i <= 3; i++ {
		people = append(people, &person{user: fmt.Sprintf("investor-%d", i), name: fmt.Sprintf("Investor %d", i), role: "investor", mfa: true})
	}
	kc := keycloak{hc: hc, base: strings.TrimSuffix(env("DEMO_KC_ADMIN_URL"), "/")}
	if err := kc.login(ctx); err != nil {
		return fmt.Errorf("keycloak admin: %w", err)
	}
	for _, p := range people {
		p.pass = rnd(20)
		if p.mfa {
			p.otp = rnd(32)
		}
		if p.sub, err = kc.user(ctx, p); err != nil {
			return fmt.Errorf("user %s: %w", p.user, err)
		}
	}
	if err := appendCredentials(people); err != nil {
		return err
	}
	byUser := map[string]*person{}
	for _, p := range people {
		byUser[p.user] = p
	}

	// ---- databases
	key, err := readHex(env("DEMO_SCOPE_KEY_FILE"))
	if err != nil {
		return err
	}
	sk, err := hex.DecodeString(strings.TrimSpace(env("BB_LEDGER_STATE_KEY")))
	if err != nil {
		return errors.New("BB_LEDGER_STATE_KEY must be hex")
	}
	dsn := func(user, pass, name string) string {
		u := url.URL{Scheme: "postgres", User: url.UserPassword(user, pass), Host: env("DEMO_DB_ADDR"), Path: "/" + name,
			RawQuery: strings.ReplaceAll(url.Values{"sslmode": {"verify-full"}, "sslrootcert": {env("DEMO_DB_CA_FILE")}}.Encode(), "+", "%20")}
		return u.String()
	}
	owner, err := pgxpool.New(ctx, dsn("bb_owner", env("DEMO_OWNER_DB_PASSWORD"), "blackbox"))
	if err != nil {
		return err
	}
	defer owner.Close()
	app, err := pgxpool.New(ctx, dsn("bb_app", env("BB_APP_DB_PASSWORD"), "blackbox"))
	if err != nil {
		return err
	}
	defer app.Close()
	lw, err := pgxpool.New(ctx, dsn("bb_lgw", env("DEMO_LEDGER_WRITER_PASSWORD"), "bb_ledger"))
	if err != nil {
		return err
	}
	defer lw.Close()
	super, err := pgx.Connect(ctx, dsn("postgres", env("BB_ENT_DB_PASSWORD"), "blackbox"))
	if err != nil {
		return err
	}
	defer super.Close(ctx)
	sc := db.Scoper{Key: key, TTL: 30 * time.Second}
	ownerLife := db.Lifecycle{Sc: sc, Pool: owner, Ledger: ledger.Store{Pool: lw}}
	iss := env("DEMO_IDP_ISSUER")

	// ---- companies: tenant, workspace, owner membership through the ledger, console roles
	tenants := map[string]string{}
	workspaces := map[string]string{}
	for _, c := range companies {
		tid := uuid()
		err := sc.InTenant(ctx, owner, tid, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, `INSERT INTO bb.tenants(id, slug, product, tombstone_retention) VALUES ($1, $2, 'data_pool', interval '30 days')`, tid, c.slug); err != nil {
				return err
			}
			var ws string
			if err := tx.QueryRow(ctx, `INSERT INTO bb.workspaces(tenant_id, name) VALUES ($1, 'main') RETURNING id::text`, tid).Scan(&ws); err != nil {
				return err
			}
			workspaces[c.slug] = ws
			o := byUser[c.slug+"-owner"]
			_, err := ownerLife.CreateMembershipTx(ctx, tx, tid, db.MembershipSpec{Issuer: iss, Subject: o.sub, Role: "owner", DisplayName: o.name})
			return err
		})
		if err != nil {
			return fmt.Errorf("company %s: %w", c.slug, err)
		}
		if _, err := ownerLife.CloseAdoption(ctx, tid); err != nil {
			return err
		}
		if _, err := ownerLife.CloseMembershipAdoption(ctx, tid); err != nil {
			return err
		}
		for role, kind := range map[string]string{"bbd_sup_kill": "kill", "bbd_sup_audit": "audit"} {
			if _, err := super.Exec(ctx, `SELECT sup.bind_tenant_role($1, $2, $3)`, role, tid, kind); err != nil {
				return fmt.Errorf("bind %s: %w", role, err)
			}
		}
		tenants[c.slug] = tid
	}

	// ---- the real API handlers, in process
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	ver := &seedVerifier{iss: iss, people: byUser, secret: rnd(32)}
	svc := &pool.Service{DB: app, Scoper: sc, Verifier: ver, CursorKey: []byte(rnd(32)), AccountKey: []byte(rnd(32)), Log: log,
		StepUp:       auth.StepUp{AMR: []string{"otp"}, MaxAge: 15 * time.Minute},
		ActionStepUp: auth.StepUp{AMR: []string{"otp"}, MaxAge: 15 * time.Minute},
		Life:         db.Lifecycle{Sc: sc, Pool: app, Ledger: ledger.Store{Pool: lw, StateKey: sk}, DisableAnchor: true}}
	mux := http.NewServeMux()
	svc.Register(mux)
	srv := httptest.NewServer(mux)
	defer srv.Close()
	a := apiClient{base: srv.URL, secret: ver.secret}

	for _, c := range companies {
		tid, ws := tenants[c.slug], workspaces[c.slug]
		ownerU, adminU := c.slug+"-owner", c.slug+"-admin"
		as := func(u string) caller { return caller{a: a, user: u, tenant: tid} }
		// members, added by the owner with each person's account code (as in the web app)
		ids := map[string]string{}
		for _, s := range []string{"admin", "analyst", "counsel", "auditor"} {
			u := c.slug + "-" + s
			code, err := as(u).get(ctx, "/v1/me", false)
			if err != nil {
				return err
			}
			r, err := as(ownerU).post(ctx, "/v1/members", map[string]any{"account_code": code["account_code"], "role": byUser[u].role, "display_name": byUser[u].name})
			if err != nil {
				return fmt.Errorf("%s: %w", u, err)
			}
			ids[s] = r["membership_id"].(string)
		}
		// the owner enables encrypted (desktop) uploads for the workspace through the API
		if _, err := as(ownerU).do(ctx, http.MethodPut, "/v1/workspaces/"+ws+"/ingestion-mode", map[string]any{"mode": "opaque"}, true); err != nil {
			return fmt.Errorf("ingestion mode: %w", err)
		}
		ad := as(adminU)
		fin, err := ad.post(ctx, "/v1/datasets", map[string]any{"workspace_id": ws, "name": "Finance", "description": "Board and finance material"})
		if err != nil {
			return err
		}
		legal, err := ad.post(ctx, "/v1/datasets", map[string]any{"workspace_id": ws, "name": "Legal", "description": "Contracts and corporate records"})
		if err != nil {
			return err
		}
		if _, err := ad.post(ctx, "/v1/datasets/"+fin["id"].(string)+"/folders", map[string]any{"name": "2026"}); err != nil {
			return err
		}
		docs := map[string]string{}
		for _, d := range []struct{ ds, name, ct, class string }{
			{fin["id"].(string), "Board deck Q3.pdf", "application/pdf", "confidential"},
			{fin["id"].(string), "Cap table.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "restricted"},
			{fin["id"].(string), "Budget 2026.xlsx", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet", "internal"},
			{legal["id"].(string), "Shareholder agreement.pdf", "application/pdf", "restricted"},
			{legal["id"].(string), "NDA template.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "internal"},
			{legal["id"].(string), "Old supplier contract.pdf", "application/pdf", "confidential"},
		} {
			r, err := ad.post(ctx, "/v1/assets", map[string]any{"dataset_id": d.ds, "name": d.name, "content_type": d.ct,
				"classification": d.class, "provenance": map[string]any{"source": "manual", "note": "synthetic demo document"}})
			if err != nil {
				return fmt.Errorf("asset %s: %w", d.name, err)
			}
			docs[d.name] = r["id"].(string)
		}
		// grants: active, soon expired, revoked
		grant := func(doc, member string, exp *time.Time) (string, error) {
			b := map[string]any{"membership_id": ids[member], "actions": []string{"metadata", "view"}}
			if exp != nil {
				b["expires_at"] = exp.UTC().Format(time.RFC3339)
			}
			r, err := ad.post(ctx, "/v1/assets/"+docs[doc]+"/grants", b)
			if err != nil {
				return "", err
			}
			return r["id"].(string), nil
		}
		if _, err := grant("Board deck Q3.pdf", "analyst", nil); err != nil {
			return err
		}
		soon := time.Now().Add(5 * time.Second)
		if _, err := grant("Budget 2026.xlsx", "analyst", &soon); err != nil {
			return err
		}
		if _, err := grant("Shareholder agreement.pdf", "counsel", nil); err != nil {
			return err
		}
		g, err := grant("Cap table.xlsx", "counsel", nil)
		if err != nil {
			return err
		}
		if _, err := ad.post(ctx, "/v1/grants/"+g+"/revoke", nil); err != nil {
			return err
		}
		// document lifecycle activity
		if _, err := ad.post(ctx, "/v1/assets/"+docs["Old supplier contract.pdf"]+"/tombstone", nil); err != nil {
			return err
		}
		if _, err := ad.post(ctx, "/v1/assets/"+docs["Shareholder agreement.pdf"]+"/legal-hold", nil); err != nil {
			return err
		}
		// data room with documents, published; invitations used, pending and revoked
		room, err := ad.post(ctx, "/v1/rooms", map[string]any{"workspace_id": ws, "name": c.name + " Series A data room", "template": "investor_standard", "nda_required": true})
		if err != nil {
			return err
		}
		rid := room["id"].(string)
		folders := map[string]string{}
		for _, f := range room["folders"].([]any) {
			f := f.(map[string]any)
			folders[f["key"].(string)] = f["id"].(string)
		}
		for doc, folder := range map[string]string{"Board deck Q3.pdf": "financial", "Cap table.xlsx": "financial", "NDA template.docx": "legal"} {
			if _, err := ad.post(ctx, "/v1/rooms/"+rid+"/documents", map[string]any{"asset_id": docs[doc], "folder_id": folders[folder]}); err != nil {
				return err
			}
		}
		if _, err := ad.post(ctx, "/v1/rooms/"+rid+"/publish", nil); err != nil {
			return err
		}
		invite := func(u string) (map[string]any, error) {
			return ad.post(ctx, "/v1/rooms/"+rid+"/invitations", map[string]any{"email": u + "@example.test", "expires_in_hours": 72})
		}
		used, err := invite("investor-1")
		if err != nil {
			return err
		}
		if _, err := (caller{a: a, user: "investor-1"}).post(ctx, "/v1/invitations/redeem", map[string]any{"token": used["token"], "accept_nda": true}); err != nil {
			return fmt.Errorf("redeem: %w", err)
		}
		if _, err := invite("investor-2"); err != nil { // stays pending
			return err
		}
		rev, err := invite("investor-3")
		if err != nil {
			return err
		}
		if _, err := ad.post(ctx, "/v1/invitations/"+rev["id"].(string)+"/revoke", nil); err != nil {
			return err
		}
		if _, err := as("investor-1").post(ctx, "/v1/rooms/"+rid+"/questions", map[string]any{"body": "Is the cap table fully diluted?", "asset_id": docs["Cap table.xlsx"]}); err != nil {
			return err
		}
		fmt.Printf("company %s (%s): tenant %s\n", c.slug, c.name, tid)
	}
	time.Sleep(6 * time.Second) // the short grants have now expired
	fmt.Println("seeded: 3 companies, users in", env("DEMO_CREDENTIALS"))
	return nil
}

func readHex(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return hex.DecodeString(strings.TrimSpace(string(b)))
}

func uuid() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b)
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// seedVerifier stands in for the IdP token inside this process only: the
// "token" names a seeded person and carries this run's random secret
// (seed:<user>:<secret>, compared in constant time), so nothing outside the
// process can use the in-process server.
type seedVerifier struct {
	iss    string
	people map[string]*person
	secret string
}

func (v *seedVerifier) Verify(_ context.Context, raw string) (auth.Principal, error) {
	rest, ok := strings.CutPrefix(raw, "seed:")
	i := strings.LastIndexByte(rest, ':')
	if !ok || i < 0 || subtle.ConstantTimeCompare([]byte(rest[i+1:]), []byte(v.secret)) != 1 {
		return auth.Principal{}, errors.New("not a seed token of this run")
	}
	p, ok := v.people[rest[:i]]
	if !ok {
		return auth.Principal{}, errors.New("unknown seed person")
	}
	return auth.Principal{Issuer: v.iss, Subject: p.sub, Email: p.user + "@example.test", EmailVerified: true,
		AMR: []string{"pwd", "otp"}, AuthTime: time.Now(), AZP: "bb-portal"}, nil
}

type apiClient struct{ base, secret string }

type caller struct {
	a            apiClient
	user, tenant string
}

func (c caller) do(ctx context.Context, method, path string, body any, tenant bool) (map[string]any, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, c.a.base+path, rd)
	req.Header.Set("Authorization", "Bearer seed:"+c.user+":"+c.a.secret)
	req.Header.Set("Content-Type", "application/json")
	if tenant && c.tenant != "" {
		req.Header.Set(pool.TenantHeader, c.tenant)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer res.Body.Close()
	raw, _ := io.ReadAll(res.Body)
	if res.StatusCode >= 300 {
		return nil, fmt.Errorf("%s %s as %s: HTTP %d %s", method, path, c.user, res.StatusCode, raw)
	}
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out, nil
}

func (c caller) post(ctx context.Context, path string, body any) (map[string]any, error) {
	return c.do(ctx, http.MethodPost, path, body, true)
}

func (c caller) get(ctx context.Context, path string, tenant bool) (map[string]any, error) {
	return c.do(ctx, http.MethodGet, path, nil, tenant)
}

type keycloak struct {
	hc    *http.Client
	base  string
	token string
}

func (k *keycloak) login(ctx context.Context) error {
	f := url.Values{"grant_type": {"password"}, "client_id": {"admin-cli"}, "username": {env("DEMO_KC_ADMIN_USER")}, "password": {env("DEMO_KC_ADMIN_PASSWORD")}}
	req, _ := http.NewRequestWithContext(ctx, http.MethodPost, k.base+"/realms/master/protocol/openid-connect/token", strings.NewReader(f.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	res, err := k.hc.Do(req)
	if err != nil {
		return err
	}
	defer res.Body.Close()
	var t struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(res.Body).Decode(&t); err != nil || t.AccessToken == "" {
		return fmt.Errorf("HTTP %d", res.StatusCode)
	}
	k.token = t.AccessToken
	return nil
}

func (k *keycloak) call(ctx context.Context, method, path string, body any) ([]byte, int, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, _ := http.NewRequestWithContext(ctx, method, k.base+"/admin/realms/blackbox"+path, rd)
	req.Header.Set("Authorization", "Bearer "+k.token)
	req.Header.Set("Content-Type", "application/json")
	res, err := k.hc.Do(req)
	if err != nil {
		return nil, 0, err
	}
	defer res.Body.Close()
	b, _ := io.ReadAll(res.Body)
	return b, res.StatusCode, nil
}

// user creates (or resets) a synthetic person with a password and, for MFA
// people, a TOTP credential (partialImport: the admin API cannot add OTP
// otherwise; same method as infra/dev/opentdf/provision-keycloak.sh), and
// returns their subject.
func (k *keycloak) user(ctx context.Context, p *person) (string, error) {
	first, last, _ := strings.Cut(p.name, " ")
	u := map[string]any{"username": p.user, "enabled": true, "email": p.user + "@example.test", "emailVerified": true,
		"firstName": first, "lastName": last,
		"credentials": []any{map[string]any{"type": "password", "value": p.pass, "temporary": false}}}
	if p.mfa {
		sd, _ := json.Marshal(map[string]string{"value": p.otp})
		cd, _ := json.Marshal(map[string]any{"subType": "totp", "digits": 6, "counter": 0, "period": 30, "algorithm": "HmacSHA1"})
		u["credentials"] = append(u["credentials"].([]any), map[string]any{"type": "otp", "userLabel": "demo-totp", "secretData": string(sd), "credentialData": string(cd)})
	}
	if b, st, err := k.call(ctx, http.MethodPost, "/partialImport", map[string]any{"ifResourceExists": "OVERWRITE", "users": []any{u}}); err != nil || st/100 != 2 {
		return "", fmt.Errorf("partialImport HTTP %d %s %v", st, b, err)
	}
	b, st, err := k.call(ctx, http.MethodGet, "/users?exact=true&username="+url.QueryEscape(p.user), nil)
	if err != nil || st != 200 {
		return "", fmt.Errorf("lookup HTTP %d %v", st, err)
	}
	var found []struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(b, &found); err != nil || len(found) != 1 {
		return "", errors.New("user not found after import")
	}
	return found[0].ID, nil
}

func appendCredentials(people []*person) error {
	f, err := os.OpenFile(env("DEMO_CREDENTIALS"), os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	var b strings.Builder
	b.WriteString("\n## Seeded companies (synthetic: Acme, Globex, Initech)\n\n| User | Role | Password | Authenticator |\n|---|---|---|---|\n")
	for _, p := range people {
		otp := "—"
		if p.mfa {
			otp = fmt.Sprintf("otpauth://totp/BLACKBOX:%s?secret=%s&issuer=BLACKBOX&digits=6&period=30&algorithm=SHA1",
				p.user, strings.TrimRight(base32.StdEncoding.EncodeToString([]byte(p.otp)), "="))
		}
		fmt.Fprintf(&b, "| %s | %s | `%s` | %s |\n", p.user, p.role, p.pass, otp)
	}
	b.WriteString("\nInvestors: investor-1 has redeemed each company's data-room invitation; investor-2's are pending; investor-3's were revoked.\n")
	_, err = f.WriteString(b.String())
	return err
}
