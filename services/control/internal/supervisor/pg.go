package supervisor

import (
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Role is one of the four database roles of the supervisor design.
type Role string

const (
	RoleSupervisor Role = "supervisor" // issue, request, revoke, kill
	RoleEnforcer   Role = "enforcer"   // consume, log_deny, read approver keys
	RoleAdmin      Role = "admin"      // approver registry, lift a kill, revoke, kill
	RoleAuditor    Role = "auditor"    // read the audit chain only
	// RoleIdentity is the workload-identity issuer of the secrets broker
	// (VAULT F1): a second enforcement point that may mint one identity per
	// use the broker consumed. Bound to tenants like an enforcer.
	RoleIdentity Role = "identity"
	// Tenant-bound roles for an application (the Data Pool console), bound per
	// tenant by an admin with sup.bind_tenant_role (migration 0202):
	RoleTenantKill  Role = "tenant_kill"  // sup.tenant_kill only: no unkill, approver, enforcer or revoke powers
	RoleTenantAudit Role = "tenant_audit" // sup.tenant_audit + sup.tenant_audit_verify only: non-secret fields, no table SELECT
)

var roleFuncs = map[Role][]string{
	RoleSupervisor: {"sup.create_request(uuid, uuid, text, text, bytea, timestamptz)", "sup.register_capability(text)",
		"sup.revoke_capability(uuid, uuid)", "sup.revoke_all(uuid, text)", "sup.kill(uuid, text)"},
	// Enforcers act only for tenants an admin bound them to (sup.bind_enforcer).
	RoleEnforcer: {"sup.consume(uuid, uuid, text, text, uuid, bytea, text)", "sup.log_deny(uuid, uuid, text, text)",
		"sup.approver_key(uuid, text)"},
	RoleIdentity: {"sup.mint_identity(uuid, uuid, text, text, uuid, bytea, text)", "sup.log_deny(uuid, uuid, text, text)",
		"sup.approver_key(uuid, text)"},
	RoleAdmin: {"sup.register_approver(uuid, text, text, bytea)", "sup.bind_enforcer_kind(name, uuid, text)", "sup.revoke_approver(uuid, text)", "sup.unkill(uuid, text)",
		"sup.bind_enforcer(name, uuid)", "sup.revoke_capability(uuid, uuid)", "sup.revoke_all(uuid, text)", "sup.kill(uuid, text)",
		"sup.bind_tenant_role(name, uuid, text)"},
	RoleTenantKill:  {"sup.tenant_kill(uuid, text, text)"},
	RoleTenantAudit: {"sup.tenant_audit(uuid, integer)", "sup.tenant_audit_verify(uuid)"},
}

var roleTables = map[Role]string{
	RoleSupervisor: "GRANT SELECT ON sup.approver_keys TO %s",            // global: the supervisor serves every tenant
	RoleAuditor:    "GRANT SELECT ON sup.audit, sup.approver_keys TO %s", // approver public keys: to verify 'approve' events
}

// Grant gives a login role exactly the privileges of kind (all earlier sup
// grants are revoked first). It refuses superuser or BYPASSRLS roles. It never
// grants anything on schema bb: none of these roles can read documents.
func Grant(ctx context.Context, owner *pgx.Conn, kind Role, role string) error {
	var super, bypass bool
	if err := owner.QueryRow(ctx, `SELECT rolsuper, rolbypassrls FROM pg_roles WHERE rolname = $1`, role).Scan(&super, &bypass); err != nil {
		return fmt.Errorf("role %s: %w", role, err)
	}
	if super || bypass {
		return fmt.Errorf("role %s must be NOSUPERUSER NOBYPASSRLS", role)
	}
	r := pgx.Identifier{role}.Sanitize()
	stmts := []string{
		"REVOKE ALL ON ALL TABLES IN SCHEMA sup FROM " + r,
		"REVOKE ALL ON ALL FUNCTIONS IN SCHEMA sup FROM " + r,
		"GRANT USAGE ON SCHEMA sup TO " + r,
	}
	for _, f := range roleFuncs[kind] {
		stmts = append(stmts, "GRANT EXECUTE ON FUNCTION "+f+" TO "+r)
	}
	if t, ok := roleTables[kind]; ok {
		stmts = append(stmts, fmt.Sprintf(t, r))
	}
	return pgx.BeginFunc(ctx, owner, func(tx pgx.Tx) error {
		for _, s := range stmts {
			if _, err := tx.Exec(ctx, s); err != nil {
				return fmt.Errorf("%s: %w", s, err)
			}
		}
		return nil
	})
}

func mapErr(err error) error {
	var pe *pgconn.PgError
	if errors.As(err, &pe) && pe.Code == "BB403" {
		return deny("%s", pe.Message)
	}
	return err
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// PGSupervisor is the supervisor's store; its pool logs in as a RoleSupervisor role.
type PGSupervisor struct{ Pool *pgxpool.Pool }

func (p PGSupervisor) CreateRequest(ctx context.Context, r ApprovalRequest) error {
	d, err := hex.DecodeString(r.OpDigest)
	if err != nil {
		return err
	}
	_, err = p.Pool.Exec(ctx, `SELECT sup.create_request($1, $2, $3, $4, $5, $6)`, r.ID, r.Tenant, r.Requester, r.Subject, d, r.ExpiresAt)
	return mapErr(err)
}

func (p PGSupervisor) RegisterCapability(ctx context.Context, token string) error {
	_, err := p.Pool.Exec(ctx, `SELECT sup.register_capability($1)`, token)
	return mapErr(err)
}

// RevokeCapability revokes one capability.
func (p PGSupervisor) RevokeCapability(ctx context.Context, tenant, id string) error {
	_, err := p.Pool.Exec(ctx, `SELECT sup.revoke_capability($1, $2)`, tenant, id)
	return err
}

// RevokeAll revokes every capability of subject issued so far, or of the whole tenant when subject is "".
func (p PGSupervisor) RevokeAll(ctx context.Context, tenant, subject string) error {
	_, err := p.Pool.Exec(ctx, `SELECT sup.revoke_all($1, $2)`, tenant, nullable(subject))
	return err
}

// Kill engages the kill switch for subject, or for the whole tenant when subject is "".
// When it returns nil, every later Verify for that scope is denied (see supervisor.md §4).
func (p PGSupervisor) Kill(ctx context.Context, tenant, subject string) error {
	_, err := p.Pool.Exec(ctx, `SELECT sup.kill($1, $2)`, tenant, nullable(subject))
	return err
}

// PGEnforcer is the enforcement point's online check (Online and ApproverKeys).
type PGEnforcer struct{ Pool *pgxpool.Pool }

func (p PGEnforcer) Consume(ctx context.Context, c *Capability, tokenSHA []byte, resource string) error {
	var res string
	if err := p.Pool.QueryRow(ctx, `SELECT sup.consume($1,$2,$3,$4,$5,$6,$7)`,
		c.ID, c.Tenant, c.Subject, string(c.Operation), nullable(c.ApprovalRef), tokenSHA, resource).Scan(&res); err != nil {
		return deny("online check unavailable or refused: %v", err) // fail closed
	}
	if res != "ok" {
		return deny("%s", res)
	}
	return nil
}

// PGIdentity is the workload-identity issuer's online check (Online): its
// pool logs in as a RoleIdentity role bound to the tenant with BindIdentity.
// Consume calls sup.mint_identity, which pairs the identity with one use that
// a BindSecretsBroker role consumed for exactly this resource and that has no
// identity yet.
type PGIdentity struct{ Pool *pgxpool.Pool }

func (p PGIdentity) Consume(ctx context.Context, c *Capability, tokenSHA []byte, resource string) error {
	var res string
	if err := p.Pool.QueryRow(ctx, `SELECT sup.mint_identity($1,$2,$3,$4,$5,$6,$7)`,
		c.ID, c.Tenant, c.Subject, string(c.Operation), nullable(c.ApprovalRef), tokenSHA, resource).Scan(&res); err != nil {
		return deny("online check unavailable or refused: %v", err) // fail closed
	}
	if res != "ok" {
		return deny("%s", res)
	}
	return nil
}

func (p PGIdentity) Deny(ctx context.Context, tenant, capID, subject, reason string) {
	PGEnforcer(p).Deny(ctx, tenant, capID, subject, reason)
}

func (p PGEnforcer) Deny(ctx context.Context, tenant, capID, subject, reason string) {
	if !uuidRe.MatchString(capID) {
		capID = ""
	}
	_, _ = p.Pool.Exec(ctx, `SELECT sup.log_deny($1, $2, $3, $4)`, tenant, nullable(capID), nullable(subject), reason)
}

func (p PGEnforcer) ApproverKey(ctx context.Context, tenant, keyID string) (string, ed25519.PublicKey, error) {
	var sub *string
	var pub []byte
	if err := p.Pool.QueryRow(ctx, `SELECT subject, public_key FROM sup.approver_key($1, $2)`, tenant, keyID).Scan(&sub, &pub); err != nil || sub == nil {
		return "", nil, errors.New("unknown or revoked approver key, or enforcer not bound to tenant")
	}
	return *sub, ed25519.PublicKey(pub), nil
}

// PGApprovers reads the approver registry (for the supervisor's own pre-check).
type PGApprovers struct{ Pool *pgxpool.Pool }

func (p PGApprovers) ApproverKey(ctx context.Context, tenant, keyID string) (string, ed25519.PublicKey, error) {
	return approverKey(ctx, p.Pool, tenant, keyID)
}

func approverKey(ctx context.Context, pool *pgxpool.Pool, tenant, keyID string) (string, ed25519.PublicKey, error) {
	var sub string
	var pub []byte
	err := pool.QueryRow(ctx, `SELECT subject, public_key FROM sup.approver_keys
		WHERE tenant_id = $1 AND key_id = $2 AND revoked_at IS NULL`, tenant, keyID).Scan(&sub, &pub)
	if err != nil {
		return "", nil, errors.New("unknown or revoked approver key")
	}
	return sub, ed25519.PublicKey(pub), nil
}

// PGAdmin is the human administration path.
type PGAdmin struct{ Pool *pgxpool.Pool }

func (p PGAdmin) RegisterApprover(ctx context.Context, tenant, keyID, subject string, pub ed25519.PublicKey) error {
	_, err := p.Pool.Exec(ctx, `SELECT sup.register_approver($1, $2, $3, $4)`, tenant, keyID, subject, []byte(pub))
	return err
}

func (p PGAdmin) RevokeApprover(ctx context.Context, tenant, keyID string) error {
	_, err := p.Pool.Exec(ctx, `SELECT sup.revoke_approver($1, $2)`, tenant, keyID)
	return err
}

// BindEnforcer lets login role act as the enforcement point of tenant.
func (p PGAdmin) BindEnforcer(ctx context.Context, role, tenant string) error {
	_, err := p.Pool.Exec(ctx, `SELECT sup.bind_enforcer($1, $2)`, role, tenant)
	return err
}

// Binding kinds (migration 0201). sup.mint_identity requires its caller to be
// bound as BindIdentity and pairs each identity with a use consumed by a role
// bound as BindSecretsBroker for the same tenant.
const (
	BindEnforcer      = "enforcer"
	BindSecretsBroker = "secrets-broker"
	BindIdentity      = "identity"
)

// BindEnforcerKind binds login role to tenant with a kind (insert or change).
func (p PGAdmin) BindEnforcerKind(ctx context.Context, role, tenant, kind string) error {
	_, err := p.Pool.Exec(ctx, `SELECT sup.bind_enforcer_kind($1, $2, $3)`, role, tenant, kind)
	return err
}

func (p PGAdmin) Unkill(ctx context.Context, tenant, subject string) error {
	_, err := p.Pool.Exec(ctx, `SELECT sup.unkill($1, $2)`, tenant, nullable(subject))
	return err
}
