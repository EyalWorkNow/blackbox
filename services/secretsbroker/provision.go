package secretsbroker

import (
	"context"
	"embed"
	"errors"
	"fmt"
	"net/http"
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

// Provision configures OpenBao for the broker. It runs once with a
// provisioning token (root or a bootstrap admin token) that is never given to
// the broker. Mount paths are fixed: kv/ (v2), database/, auth/jwt.
type Provision struct {
	Addr            string
	Token           string
	HTTP            *http.Client
	IssuerKeyPEM    string // Ed25519 public key of the IdentitySource
	Issuer          string
	Tenants         []ProvisionTenant
	Agents          map[string]Agent
	HTTPTargets     map[string]HTTPTarget // key "<tenant>/<name>"
	DBTTL, DBMaxTTL string
}

// Run provisions and returns the auth/jwt mount accessor.
func (p Provision) Run(ctx context.Context) (string, error) {
	hc := p.HTTP
	if hc == nil {
		hc = noRedirects(&http.Client{})
	}
	var err error
	do := func(method, path string, in, out any) {
		if err != nil {
			return
		}
		code, e := Call(ctx, hc, p.Addr, method, p.Token, path, in, out)
		if e == nil && code >= 300 {
			e = fmt.Errorf("HTTP %d", code)
		}
		if e != nil {
			err = fmt.Errorf("%s %s: %w", method, path, e)
		}
	}
	if err := validateRegistry(p.Agents, p.HTTPTargets); err != nil {
		return "", err
	}
	do("POST", "sys/mounts/kv", map[string]any{"type": "kv", "options": map[string]string{"version": "2"}}, nil)
	do("POST", "sys/mounts/database", map[string]any{"type": "database"}, nil)
	do("POST", "sys/auth/jwt", map[string]any{"type": "jwt"}, nil)
	var auths struct {
		Data map[string]struct {
			Accessor string `json:"accessor"`
		} `json:"data"`
	}
	do("GET", "sys/auth", nil, &auths)
	if err != nil {
		return "", err
	}
	acc := auths.Data["jwt/"].Accessor
	if acc == "" {
		return "", errors.New("jwt mount accessor not found")
	}
	do("POST", "auth/jwt/config", map[string]any{"jwt_validation_pubkeys": []string{p.IssuerKeyPEM},
		"jwt_supported_algs": []string{"EdDSA"}, "bound_issuer": p.Issuer}, nil)
	for _, name := range []string{RoleAgentOp, RoleLeaseAdmin, RoleRotator} {
		hcl, e := PolicyHCL(name, acc)
		if e != nil {
			return "", e
		}
		do("POST", "sys/policies/acl/"+name, map[string]string{"policy": hcl}, nil)
		do("POST", "auth/jwt/role/"+name, JWTRole(name), nil)
	}
	for _, t := range p.Tenants {
		if !nameRE.MatchString(t.Tenant) {
			return "", ErrBadWorkload
		}
		do("POST", "database/config/"+t.Tenant, map[string]any{"plugin_name": "postgresql-database-plugin",
			"connection_url": t.ConnectionURL, "username": t.RootUser, "password": t.RootPassword,
			"allowed_roles": t.Tenant + ".*"}, nil)
	}
	for _, w := range registryScopes(p.Agents, p.HTTPTargets) {
		if w.DB != "" {
			do("POST", "database/roles/"+w.Tenant+"."+w.Agent+"."+w.DB, DBRole(w.Tenant, p.DBTTL, p.DBMaxTTL), nil)
		}
		// Pre-create the entity and alias so Terminate can always disable
		// the identity, even for a scope that never logged in.
		var ent struct {
			Data struct {
				ID string `json:"id"`
			} `json:"data"`
		}
		do("POST", "identity/entity", map[string]any{"name": EntityName(w)}, &ent)
		do("POST", "identity/entity-alias", map[string]any{"name": w.Subject(), "canonical_id": ent.Data.ID, "mount_accessor": acc}, nil)
	}
	return acc, err
}

// registryScopes lists every agent-op workload the registry can request.
func registryScopes(agents map[string]Agent, targets map[string]HTTPTarget) []Workload {
	var out []Workload
	for name, a := range agents {
		for db := range a.DBs {
			out = append(out, Workload{Role: RoleAgentOp, Tenant: a.Tenant, Agent: name, DB: db})
		}
		for h := range a.HTTP {
			out = append(out, Workload{Role: RoleAgentOp, Tenant: a.Tenant, Agent: name, KV: targets[a.Tenant+"/"+h].Secret})
		}
	}
	return out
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
