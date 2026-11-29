package secretsbroker

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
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

// JWTRole is the auth/jwt role definition for policy/bb_role name.
func JWTRole(name string) map[string]any {
	return map[string]any{
		"role_type": "jwt", "user_claim": "sub", "bound_audiences": []string{"openbao"},
		"bound_claims":   map[string]string{"bb_role": name},
		"claim_mappings": map[string]string{"tenant": "tenant", "agent": "agent", "db": "db", "kv": "kv"},
		"token_policies": []string{name}, "token_no_default_policy": true,
		"token_ttl": "60s", "token_max_ttl": "120s", "token_type": "service",
		"clock_skew_leeway": 1, "expiration_leeway": 1, "not_before_leeway": 1,
	}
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
	IssuerKeyPEM    string       // Ed25519 public key of the IdentitySource
	Issuer          string
	Tenants         []ProvisionTenant
	Agents          map[string]Agent
	HTTPTargets     map[string]HTTPTarget // key "<tenant>/<name>"
	DBTTL, DBMaxTTL string
	// AllowInsecureTransport permits http:// OpenBao and DB connection URLs
	// without sslmode=verify-full. Dev/test only.
	AllowInsecureTransport bool
}

// Run provisions and returns the auth/jwt mount accessor.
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
	hc := noRedirects(p.HTTP)
	var err error
	// do performs one call; codes in ok (default: any 2xx) are success.
	do := func(method, path string, in, out any, ok ...int) int {
		if err != nil {
			return 0
		}
		code, e := Call(ctx, hc, p.Addr, method, p.Token, path, in, out)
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
			err = fmt.Errorf("%s %s: %w", method, path, e)
		}
		return code
	}
	var mounts, auths struct {
		Data map[string]struct {
			Type     string            `json:"type"`
			Accessor string            `json:"accessor"`
			Options  map[string]string `json:"options"`
		} `json:"data"`
	}
	do("GET", "sys/mounts", nil, &mounts)
	do("GET", "sys/auth", nil, &auths)
	if err != nil {
		return "", err
	}
	for path, want := range map[string]string{"kv/": "kv", "database/": "database"} {
		m, exists := mounts.Data[path]
		switch {
		case !exists && path == "kv/":
			do("POST", "sys/mounts/kv", map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}, nil)
		case !exists:
			do("POST", "sys/mounts/database", map[string]any{"type": "database"}, nil)
		case m.Type != want || (path == "kv/" && m.Options["version"] != "2"):
			return "", fmt.Errorf("mount %s exists with unexpected type %q", path, m.Type)
		}
	}
	if j, exists := auths.Data["jwt/"]; !exists {
		do("POST", "sys/auth/jwt", map[string]any{"type": "jwt"}, nil)
		do("GET", "sys/auth", nil, &auths)
	} else if j.Type != "jwt" {
		return "", errors.New("auth mount jwt/ exists with unexpected type")
	}
	acc := auths.Data["jwt/"].Accessor
	if err != nil {
		return "", err
	}
	if acc == "" {
		return "", errors.New("jwt mount accessor not found")
	}
	// Config, policies and roles are upserts (idempotent by nature).
	do("POST", "auth/jwt/config", map[string]any{"jwt_validation_pubkeys": []string{p.IssuerKeyPEM},
		"jwt_supported_algs": []string{"EdDSA"}, "bound_issuer": p.Issuer}, nil)
	for _, name := range []string{RoleAgentOp, RoleLeaseAdmin, RoleRotator} {
		hcl, e := PolicyHCL(name, acc)
		if e != nil {
			return "", e
		}
		if name == RoleRotator {
			hcl += rotatorKVPaths(p.HTTPTargets)
		}
		do("POST", "sys/policies/acl/"+name, map[string]string{"policy": hcl}, nil)
		do("POST", "auth/jwt/role/"+name, JWTRole(name), nil)
	}
	for _, t := range p.Tenants {
		// Never overwrite an existing connection: after rotate-root the
		// configured password is the rotated one.
		if do("GET", "database/config/"+t.Tenant, nil, nil, 404) == 404 {
			do("POST", "database/config/"+t.Tenant, map[string]any{"plugin_name": "postgresql-database-plugin",
				"connection_url": t.ConnectionURL, "username": t.RootUser, "password": t.RootPassword,
				"allowed_roles": t.Tenant + ".*"}, nil)
		}
	}
	for _, w := range registryScopes(p.Agents, p.HTTPTargets) {
		if w.DB != "" {
			do("POST", "database/roles/"+w.Tenant+"."+w.Agent+"."+w.DB, DBRole(w.Tenant, p.DBTTL, p.DBMaxTTL), nil)
		}
		// Pre-create the entity and alias so Terminate can always disable
		// the identity, even for a scope that never logged in.
		var ent, owner struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		if do("GET", "identity/entity/name/"+EntityName(w), nil, &ent, 404) == 404 {
			do("POST", "identity/entity", map[string]any{"name": EntityName(w)}, &ent)
		}
		do("POST", "identity/lookup/entity", map[string]string{"alias_name": w.Subject(), "alias_mount_accessor": acc}, &owner)
		switch {
		case err != nil:
		case ent.Data.ID == "":
			err = fmt.Errorf("entity %s: no id", EntityName(w))
		case owner.Data.ID == "":
			do("POST", "identity/entity-alias", map[string]any{"name": w.Subject(), "canonical_id": ent.Data.ID, "mount_accessor": acc}, nil)
		case owner.Data.ID != ent.Data.ID:
			// A login happened before provisioning and auto-created another
			// entity for this subject. Terminate could not disable it via the
			// named entity, so refuse instead of reporting success.
			err = fmt.Errorf("alias %s is bound to another entity (%s), not %s", w.Subject(), owner.Data.ID, EntityName(w))
		}
	}
	return acc, err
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

// checkDSN requires a postgres URL with sslmode=verify-full unless insecure
// transport is explicitly allowed.
func checkDSN(dsn string, allowInsecure bool) error {
	// OpenBao connection URLs carry {{username}}/{{password}} templates.
	u, err := url.Parse(strings.NewReplacer("{{username}}", "u", "{{password}}", "p").Replace(dsn))
	if err != nil || (u.Scheme != "postgres" && u.Scheme != "postgresql") {
		return ErrConfig
	}
	if allowInsecure || u.Query().Get("sslmode") == "verify-full" {
		return nil
	}
	return ErrConfig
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
