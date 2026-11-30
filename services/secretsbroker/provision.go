package secretsbroker

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"embed"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// Shipped OpenBao and PostgreSQL artifacts. The integration test provisions
// through Provision.Run, so what is tested is what ships.
//
//go:embed bao/*.hcl bao/postgres-tenant.sql
var artifacts embed.FS

// PolicyHCL returns a shipped ACL policy with the JWT mount accessor filled in.
func PolicyHCL(name, jwtMountAccessor string) (string, error) {
	b, err := artifacts.ReadFile("bao/" + name + ".hcl")
	if err != nil {
		return "", err
	}
	return strings.ReplaceAll(string(b), "JWT_MOUNT_ACCESSOR", jwtMountAccessor), nil
}

var schemaRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,40}$`)

// TenantSchema maps a tenant id to its PostgreSQL schema name.
func TenantSchema(tenant string) string { return strings.ReplaceAll(tenant, "-", "_") }

// TenantDBSQL returns the per-tenant PostgreSQL prerequisites (run by the DB
// owner). rootPassword is embedded as a quoted literal.
func TenantDBSQL(schema, rootPassword string) (string, error) {
	if !schemaRE.MatchString(schema) {
		return "", ErrBadWorkload
	}
	b, err := artifacts.ReadFile("bao/postgres-tenant.sql")
	if err != nil {
		return "", err
	}
	s := strings.ReplaceAll(string(b), "__ROOT_PASSWORD__", "'"+strings.ReplaceAll(rootPassword, "'", "''")+"'")
	return strings.ReplaceAll(s, "__SCHEMA__", schema), nil
}

// JWTRole is the OpenBao JWT role definition for a role name (RoleAgentDB,
// RoleAgentKV on AgentJWTMount; RoleLeaseAdmin, RoleRotator on OpsJWTMount).
//
// Agent roles (VAULT F1): glob bound claims require bb_role = the role, bb_op
// = the role's one brokered operation, a present db (agent-db) or kv
// (agent-kv) claim, and a bb_cap of capability-id SHAPE (glob "*-*-*-*-*";
// OpenBao cannot check hex or that the capability exists). bb_cap/bb_op are
// mapped into token metadata. These are shape checks only: the independent
// guarantee is that only the capability-verifying issuer holds the agent
// mount's key. The scope comes from tenant/agent/db|kv, which that issuer
// derives from the verified capability resource.
func JWTRole(name string) map[string]any {
	r := map[string]any{
		"role_type": "jwt", "user_claim": "sub", "bound_audiences": []string{"openbao"},
		"bound_claims":   map[string]any{"bb_role": name},
		"claim_mappings": map[string]string{"tenant": "tenant", "agent": "agent", "db": "db", "kv": "kv"},
		"token_policies": []string{name}, "token_no_default_policy": true,
		"token_ttl": "60s", "token_max_ttl": "120s", "token_type": "service",
		"clock_skew_leeway": 1, "expiration_leeway": 1, "not_before_leeway": 1,
	}
	op, scope := OpDBQuery, "db"
	switch name {
	case RoleAgentKV:
		op, scope = OpHTTPCall, "kv"
	case RoleAgentDB:
	default:
		return r
	}
	r["bound_claims_type"] = "glob"
	r["bound_claims"] = map[string]any{"bb_role": name, "bb_op": op, scope: "*", "bb_cap": "*-*-*-*-*"}
	r["claim_mappings"] = map[string]string{"tenant": "tenant", "agent": "agent", "db": "db", "kv": "kv", "bb_cap": "cap", "bb_op": "op"}
	return r
}

// DBRole is the database engine role for one agent's access to one tenant DB.
// Revocation ends live sessions first: DROP ROLE does not end connections.
func DBRole(tenant, ttl, maxTTL string) map[string]any {
	reader := TenantSchema(tenant) + "_reader"
	return map[string]any{
		"db_name":             tenant,
		"creation_statements": []string{`CREATE ROLE "{{name}}" WITH LOGIN PASSWORD '{{password}}' VALID UNTIL '{{expiration}}' IN ROLE ` + reader + `;`},
		"revocation_statements": []string{
			`SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE usename = '{{name}}';`,
			`DROP ROLE IF EXISTS "{{name}}";`,
		},
		"default_ttl": ttl, "max_ttl": maxTTL,
	}
}

// EntityName is the OpenBao entity name pre-created for a workload scope.
func EntityName(w Workload) string { return strings.ReplaceAll(w.Subject(), "/", ".") }

// ProvisionTenant is one tenant database known to the DB engine.
type ProvisionTenant struct {
	Tenant        string
	ConnectionURL string // postgresql://{{username}}:{{password}}@host:5432/db?sslmode=...
	RootUser      string
	RootPassword  string
}

// Provision configures OpenBao for the broker with a provisioning token
// (root or a bootstrap admin token) that is never given to the broker. Mount
// paths are fixed: kv/ (v2), database/, auth/jwt. Run is idempotent: it reads
// before it creates, so it can be re-run after a registry change.
type Provision struct {
	Addr            string // https:// unless AllowInsecureTransport
	Token           string
	HTTP            *http.Client // redirects are never followed (wrapped)
	IssuerKeyPEM    string       // Ed25519 public key of the OPERATOR signer (lease-admin, rotator) on auth/jwt
	AgentKeyPEM     string       // Ed25519 public key of the capability-verifying agent issuer on auth/jwt-agent; must differ
	Issuer          string
	Tenants         []ProvisionTenant
	Agents          map[string]Agent
	HTTPTargets     map[string]HTTPTarget // key "<tenant>/<name>"
	DBTTL, DBMaxTTL string
	// AllowInsecureTransport permits http:// OpenBao and DB connection URLs
	// without sslmode=verify-full. Dev/test only.
	AllowInsecureTransport bool
}

// Run provisions and returns the auth/jwt-agent mount accessor (the agent
// entities' aliases live there; Config.JWTMountAccessor). Pre-existing state
// is never trusted: every object Run manages is read back and compared with
// its expected definition, and unexpected auth mounts, ACL policies, JWT
// roles and DB roles make Run fail. Run does not repair a mismatch; an
// operator must remove the tampered object first.
func (p Provision) Run(ctx context.Context) (string, error) {
	if err := checkURL(p.Addr, p.AllowInsecureTransport); err != nil {
		return "", err
	}
	for _, t := range p.Tenants {
		if !nameRE.MatchString(t.Tenant) {
			return "", ErrBadWorkload
		}
		if err := checkDSN(t.ConnectionURL, p.AllowInsecureTransport); err != nil {
			return "", err
		}
	}
	if err := validateRegistry(p.Agents, p.HTTPTargets); err != nil {
		return "", err
	}
	// F1: agent and operator JWTs must be verified with different Ed25519 keys
	// (compared as parsed keys, not PEM text).
	opsKey, err1 := parseEd25519PEM(p.IssuerKeyPEM)
	agentKey, err2 := parseEd25519PEM(p.AgentKeyPEM)
	if err1 != nil || err2 != nil || opsKey.Equal(agentKey) {
		return "", ErrConfig
	}
	pr := &provisioner{p: p, ctx: ctx, hc: noRedirects(p.HTTP)}
	acc := pr.run()
	return acc, pr.err
}

type provisioner struct {
	p   Provision
	ctx context.Context
	hc  *http.Client
	err error
}

// do performs one call; codes in ok (default: any 2xx) are success. After
// the first error every further call is skipped.
func (r *provisioner) do(method, path string, in, out any, ok ...int) int {
	if r.err != nil {
		return 0
	}
	code, e := Call(r.ctx, r.hc, r.p.Addr, method, r.p.Token, path, in, out)
	if e == nil {
		good := code >= 200 && code < 300
		for _, c := range ok {
			good = good || c == code
		}
		if !good {
			e = fmt.Errorf("HTTP %d", code)
		}
	}
	if e != nil {
		r.err = fmt.Errorf("%s %s: %w", method, path, e)
	}
	return code
}

func (r *provisioner) fail(format string, a ...any) {
	if r.err == nil {
		r.err = fmt.Errorf(format, a...)
	}
}

// list returns the keys of a LIST endpoint (404 = empty).
func (r *provisioner) list(path string) []string {
	var out struct {
		Data struct {
			Keys []string `json:"keys"`
		} `json:"data"`
	}
	r.do("GET", path+"?list=true", nil, &out, 404)
	return out.Data.Keys
}

// onlyExpected fails if keys contains anything outside want.
func (r *provisioner) onlyExpected(what string, keys []string, want map[string]bool) {
	for _, k := range keys {
		if !want[k] {
			r.fail("unexpected %s %q present", what, k)
		}
	}
}

// ensureRole creates path/name from def if absent and then requires that the
// stored definition equals, field for field, a reference role written from
// the same def at a scratch name. This catches fields a partial update would
// leave behind (token_period, groups_claim, renew statements, ...).
func (r *provisioner) ensureRole(prefix, name string, def map[string]any) {
	if r.do("GET", prefix+name, nil, nil, 404) == 404 {
		r.do("POST", prefix+name, def, nil)
	}
	ref := prefix + "bb-ref-" + randSuffix()
	var want, got struct {
		Data map[string]any `json:"data"`
	}
	r.do("POST", ref, def, nil)
	r.do("GET", ref, nil, &want)
	if r.err == nil {
		r.do("DELETE", ref, nil, nil)
	}
	r.do("GET", prefix+name, nil, &got)
	if r.err != nil {
		return
	}
	var diff []string
	for k := range union(want.Data, got.Data) {
		if !reflect.DeepEqual(want.Data[k], got.Data[k]) {
			diff = append(diff, k)
		}
	}
	if len(diff) > 0 {
		sort.Strings(diff)
		r.fail("%s%s differs from its expected definition in %v", prefix, name, diff)
	}
}

func union(a, b map[string]any) map[string]bool {
	u := map[string]bool{}
	for k := range a {
		u[k] = true
	}
	for k := range b {
		u[k] = true
	}
	return u
}

func randSuffix() string {
	b := make([]byte, 6)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func (r *provisioner) run() string {
	p := r.p
	var mounts, auths struct {
		Data map[string]struct {
			Type     string            `json:"type"`
			Accessor string            `json:"accessor"`
			Options  map[string]string `json:"options"`
		} `json:"data"`
	}
	r.do("GET", "sys/mounts", nil, &mounts)
	r.do("GET", "sys/auth", nil, &auths)
	if r.err != nil {
		return ""
	}
	for path, want := range map[string]string{"kv/": "kv", "database/": "database"} {
		m, exists := mounts.Data[path]
		switch {
		case !exists && path == "kv/":
			r.do("POST", "sys/mounts/kv", map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}, nil)
		case !exists:
			r.do("POST", "sys/mounts/database", map[string]any{"type": "database"}, nil)
		case m.Type != want || (path == "kv/" && m.Options["version"] != "2"):
			r.fail("mount %s exists with unexpected type %q", path, m.Type)
		}
	}
	for path := range auths.Data {
		if path != "token/" && path != OpsJWTMount+"/" && path != AgentJWTMount+"/" {
			r.fail("unexpected auth mount %q present", path)
		}
	}
	accs := map[string]string{}
	for mount, key := range map[string]string{OpsJWTMount: p.IssuerKeyPEM, AgentJWTMount: p.AgentKeyPEM} {
		if j, exists := auths.Data[mount+"/"]; !exists {
			r.do("POST", "sys/auth/"+mount, map[string]any{"type": "jwt"}, nil)
			r.do("GET", "sys/auth", nil, &auths)
		} else if j.Type != "jwt" {
			r.fail("auth mount %s/ exists with unexpected type %q", mount, j.Type)
		}
		accs[mount] = auths.Data[mount+"/"].Accessor
		if r.err == nil && accs[mount] == "" {
			r.fail("%s mount accessor not found", mount)
		}
		// JWT auth config: written in full, then read back. Exactly one key per
		// mount; any other key source (jwks_url, OIDC discovery) or a default
		// role is refused.
		r.do("POST", "auth/"+mount+"/config", map[string]any{"jwt_validation_pubkeys": []string{key},
			"jwt_supported_algs": []string{"EdDSA"}, "bound_issuer": p.Issuer, "default_role": "",
			"jwks_url": "", "oidc_discovery_url": ""}, nil)
		var jc struct {
			Data struct {
				Keys      []string `json:"jwt_validation_pubkeys"`
				Algs      []string `json:"jwt_supported_algs"`
				Issuer    string   `json:"bound_issuer"`
				Default   string   `json:"default_role"`
				JWKS      string   `json:"jwks_url"`
				Discovery string   `json:"oidc_discovery_url"`
			} `json:"data"`
		}
		r.do("GET", "auth/"+mount+"/config", nil, &jc)
		if r.err == nil && (len(jc.Data.Keys) != 1 || strings.TrimSpace(jc.Data.Keys[0]) != strings.TrimSpace(key) ||
			!reflect.DeepEqual(jc.Data.Algs, []string{"EdDSA"}) || jc.Data.Issuer != p.Issuer ||
			jc.Data.Default != "" || jc.Data.JWKS != "" || jc.Data.Discovery != "") {
			r.fail("auth/%s/config differs from its expected definition", mount)
		}
	}
	acc := accs[AgentJWTMount]
	if r.err != nil {
		return ""
	}
	// Policies are complete documents: an upsert replaces all of it.
	for _, name := range []string{RoleAgentDB, RoleAgentKV, RoleLeaseAdmin, RoleRotator} {
		hcl, e := PolicyHCL(name, acc)
		if e != nil {
			r.fail("%v", e)
			return ""
		}
		if name == RoleRotator {
			hcl += rotatorKVPaths(p.HTTPTargets)
		}
		r.do("POST", "sys/policies/acl/"+name, map[string]string{"policy": hcl}, nil)
	}
	for _, role := range []string{RoleAgentDB, RoleAgentKV, RoleLeaseAdmin, RoleRotator} {
		r.ensureRole("auth/"+JWTMount(role)+"/role/", role, JWTRole(role))
	}
	for _, t := range p.Tenants {
		// Never overwrite an existing connection (after rotate-root its
		// password is the rotated one); read it back and compare instead.
		if r.do("GET", "database/config/"+t.Tenant, nil, nil, 404) == 404 {
			r.do("POST", "database/config/"+t.Tenant, map[string]any{"plugin_name": "postgresql-database-plugin",
				"connection_url": t.ConnectionURL, "username": t.RootUser, "password": t.RootPassword,
				"allowed_roles": t.Tenant + ".*"}, nil)
		}
		var dc struct {
			Data struct {
				Plugin  string         `json:"plugin_name"`
				Details map[string]any `json:"connection_details"`
				Allowed []string       `json:"allowed_roles"`
				RootRot []string       `json:"root_credentials_rotate_statements"`
			} `json:"data"`
		}
		r.do("GET", "database/config/"+t.Tenant, nil, &dc)
		if r.err == nil && (dc.Data.Plugin != "postgresql-database-plugin" || dc.Data.Details["connection_url"] != t.ConnectionURL ||
			dc.Data.Details["username"] != t.RootUser || !reflect.DeepEqual(dc.Data.Allowed, []string{t.Tenant + ".*"}) || len(dc.Data.RootRot) != 0) {
			r.fail("database/config/%s differs from its expected definition", t.Tenant)
		}
	}
	dbRoles := map[string]bool{}
	for _, w := range registryScopes(p.Agents, p.HTTPTargets) {
		if w.DB != "" {
			role := w.Tenant + "." + w.Agent + "." + w.DB
			dbRoles[role] = true
			r.ensureRole("database/roles/", role, DBRole(w.Tenant, p.DBTTL, p.DBMaxTTL))
		}
		r.ensureEntity(w, acc)
	}
	// Nothing else may grant access through these mounts.
	r.onlyExpected("ACL policy", r.list("sys/policies/acl"), map[string]bool{"default": true, "root": true, RoleAgentDB: true, RoleAgentKV: true, RoleLeaseAdmin: true, RoleRotator: true})
	r.onlyExpected("JWT role", r.list("auth/"+OpsJWTMount+"/role"), map[string]bool{RoleLeaseAdmin: true, RoleRotator: true})
	r.onlyExpected("JWT role", r.list("auth/"+AgentJWTMount+"/role"), map[string]bool{RoleAgentDB: true, RoleAgentKV: true})
	r.onlyExpected("database role", r.list("database/roles"), dbRoles)
	return acc
}

// ensureEntity pre-creates the entity and alias for a scope, so Terminate can
// always disable it, and refuses an existing entity that carries policies or
// groups, is disabled, or whose alias belongs to another entity.
func (r *provisioner) ensureEntity(w Workload, acc string) {
	type entity struct {
		Data struct {
			ID       string   `json:"id"`
			Policies []string `json:"policies"`
			Groups   []string `json:"group_ids"`
			Disabled bool     `json:"disabled"`
		} `json:"data"`
	}
	var ent, owner entity
	if r.do("GET", "identity/entity/name/"+EntityName(w), nil, &ent, 404) == 404 {
		r.do("POST", "identity/entity", map[string]any{"name": EntityName(w)}, &ent)
	}
	r.do("POST", "identity/lookup/entity", map[string]string{"alias_name": w.Subject(), "alias_mount_accessor": acc}, &owner)
	switch {
	case r.err != nil:
	case ent.Data.ID == "":
		r.fail("entity %s: no id", EntityName(w))
	case len(ent.Data.Policies) > 0 || len(ent.Data.Groups) > 0:
		r.fail("entity %s carries policies %v / groups %v; agent identities get policies only from the agent-db and agent-kv roles", EntityName(w), ent.Data.Policies, ent.Data.Groups)
	case ent.Data.Disabled:
		r.fail("entity %s is disabled (terminated agent still in the registry)", EntityName(w))
	case owner.Data.ID == "":
		r.do("POST", "identity/entity-alias", map[string]any{"name": w.Subject(), "canonical_id": ent.Data.ID, "mount_accessor": acc}, nil)
	case owner.Data.ID != ent.Data.ID:
		// A login happened before provisioning and auto-created another
		// entity for this subject. Terminate could not disable it via the
		// named entity, so refuse instead of reporting success.
		r.fail("alias %s is bound to another entity (%s), not %s", w.Subject(), owner.Data.ID, EntityName(w))
	}
}

// rotatorKVPaths grants the rotator create/update on exactly the KV secrets
// the registry uses, never a wildcard.
func rotatorKVPaths(targets map[string]HTTPTarget) string {
	seen := map[string]bool{}
	var b strings.Builder
	for key, t := range targets {
		tenant, _, _ := strings.Cut(key, "/")
		p := "kv/data/" + tenant + "/" + t.Secret
		if seen[p] || !nameRE.MatchString(tenant) || !nameRE.MatchString(t.Secret) {
			continue
		}
		seen[p] = true
		fmt.Fprintf(&b, "path %q {\n  capabilities = [\"create\", \"update\"]\n}\n", p)
	}
	return b.String()
}

// registryScopes lists every agent-op workload the registry can request,
// de-duplicated (two HTTP targets may share one secret).
func registryScopes(agents map[string]Agent, targets map[string]HTTPTarget) []Workload {
	seen := map[string]bool{}
	var out []Workload
	add := func(w Workload) {
		if !seen[w.Subject()] {
			seen[w.Subject()] = true
			out = append(out, w)
		}
	}
	for name, a := range agents {
		for db := range a.DBs {
			add(Workload{Role: RoleAgentOp, Tenant: a.Tenant, Agent: name, DB: db})
		}
		for h := range a.HTTP {
			add(Workload{Role: RoleAgentOp, Tenant: a.Tenant, Agent: name, KV: targets[a.Tenant+"/"+h].Secret})
		}
	}
	return out
}

// checkURL requires https unless insecure transport is explicitly allowed.
func checkURL(u string, allowInsecure bool) error {
	if strings.HasPrefix(u, "https://") || (allowInsecure && strings.HasPrefix(u, "http://")) {
		return nil
	}
	return ErrConfig
}

// checkDSN requires a postgres URL that pgx itself resolves to TLS with
// certificate and host verification and no plaintext fallback, unless
// insecure transport is explicitly allowed. sslmode/ssl may appear once at
// most: pgx keeps the LAST value, net/url returns the first.
func checkDSN(dsn string, allowInsecure bool) error {
	if allowInsecure {
		return nil
	}
	// OpenBao connection URLs carry {{username}}/{{password}} templates.
	dsn = strings.NewReplacer("{{username}}", "u", "{{password}}", "p").Replace(dsn)
	u, err := url.Parse(dsn)
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return ErrConfig
	}
	q := u.Query()
	if len(q["sslmode"]) != 1 || q.Get("sslmode") != "verify-full" || len(q["ssl"]) != 0 {
		return ErrConfig
	}
	pc, err := pgconn.ParseConfig(dsn)
	if err != nil || pc.TLSConfig == nil || pc.TLSConfig.InsecureSkipVerify || pc.TLSConfig.ServerName == "" {
		return ErrConfig
	}
	for _, f := range pc.Fallbacks {
		if f.TLSConfig == nil || f.TLSConfig.InsecureSkipVerify {
			return ErrConfig
		}
	}
	return nil
}

// validateRegistry rejects any name that could alter a vault path or an ACL
// template, and HTTP targets without a secret.
func validateRegistry(agents map[string]Agent, targets map[string]HTTPTarget) error {
	for name, a := range agents {
		for h := range a.HTTP {
			if _, ok := targets[a.Tenant+"/"+h]; !ok || !nameRE.MatchString(h) {
				return ErrBadWorkload
			}
		}
		for db := range a.DBs {
			if !nameRE.MatchString(db) {
				return ErrBadWorkload
			}
		}
		if !nameRE.MatchString(name) || !nameRE.MatchString(a.Tenant) {
			return ErrBadWorkload
		}
	}
	for _, w := range registryScopes(agents, targets) {
		if err := w.Validate(); err != nil {
			return err
		}
	}
	return nil
}

func parseEd25519PEM(s string) (ed25519.PublicKey, error) {
	blk, _ := pem.Decode([]byte(s))
	if blk == nil || blk.Type != "PUBLIC KEY" {
		return nil, ErrConfig
	}
	k, err := x509.ParsePKIXPublicKey(blk.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := k.(ed25519.PublicKey)
	if !ok {
		return nil, ErrConfig
	}
	return pub, nil
}
