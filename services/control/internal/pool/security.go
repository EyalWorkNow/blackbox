package pool

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/EyalWorkNow/blackbox/services/control/internal/apierr"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
)

// Security administration (the web app's admin console). Thin routes over
// existing mechanisms only: tenant and authorization state, device state
// through the ledger (device.state), document policies (read), and the agent
// Supervisor's kill switch and audit chain through the Supervisor's own
// database roles. Who may act is the tenant membership role, as everywhere
// else in this package: owner/admin act, auditor reads.

// SupervisorAccess holds pools logged in as TENANT-BOUND Supervisor roles
// (migration 0202): Kill may only call sup.tenant_kill, Audit only
// sup.tenant_audit, each for the tenants an operator bound it to. The API never
// holds the Supervisor's global admin or auditor role (CheckSupervisorRole
// refuses them at startup). Either may be nil: the routes then answer
// DEPENDENCY_UNAVAILABLE.
type SupervisorAccess struct {
	Kill, Audit *pgxpool.Pool
}

// broaderSup are Supervisor functions an API role must NOT be able to execute.
var broaderSup = []string{
	"sup.register_approver(uuid, text, text, bytea)", "sup.revoke_approver(uuid, text)", "sup.unkill(uuid, text)",
	"sup.bind_enforcer(name, uuid)", "sup.bind_tenant_role(name, uuid, text)", "sup.kill(uuid, text)",
	"sup.revoke_all(uuid, text)", "sup.revoke_capability(uuid, uuid)", "sup.create_request(uuid, uuid, text, text, bytea, timestamptz)",
	"sup.register_capability(text)", "sup.consume(uuid, uuid, text, text, uuid, bytea, text)", "sup.log_deny(uuid, uuid, text, text)",
}

// CheckSupervisorRole refuses a pool whose login role has more power than the
// one tenant-bound function it is for (kind "kill" or "audit"): superuser,
// BYPASSRLS, membership in the sup schema owner, table SELECT on sup, or
// EXECUTE on any broader Supervisor function.
func CheckSupervisorRole(ctx context.Context, p *pgxpool.Pool, kind string) error {
	want := map[string]string{"kill": "sup.tenant_kill(uuid, text, text)", "audit": "sup.tenant_audit(uuid, integer)"}[kind]
	if want == "" {
		return errors.New("supervisor role kind must be kill|audit")
	}
	other := map[string]string{"kill": "sup.tenant_audit(uuid, integer)", "audit": "sup.tenant_kill(uuid, text, text)"}[kind]
	var bad []string
	var super, bypass, owner, can, canOther, tables bool
	err := p.QueryRow(ctx, `SELECT r.rolsuper, r.rolbypassrls,
		pg_has_role(current_user, (SELECT nspowner FROM pg_namespace WHERE nspname = 'sup'), 'MEMBER'),
		has_function_privilege(current_user, $1, 'EXECUTE'), has_function_privilege(current_user, $2, 'EXECUTE'),
		EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
		         WHERE n.nspname = 'sup' AND c.relkind IN ('r', 'v', 'm', 'p') AND has_table_privilege(current_user, c.oid, 'SELECT'))
		FROM pg_roles r WHERE r.rolname = current_user`, want, other).Scan(&super, &bypass, &owner, &can, &canOther, &tables)
	if err != nil {
		return err
	}
	if super || bypass || owner || tables || canOther || !can {
		bad = append(bad, "role attributes, ownership, table access or the wrong function")
	}
	for _, f := range broaderSup {
		var x bool
		if err := p.QueryRow(ctx, `SELECT has_function_privilege(current_user, $1, 'EXECUTE')`, f).Scan(&x); err != nil {
			return err
		}
		if x {
			bad = append(bad, f)
		}
	}
	if len(bad) > 0 {
		return fmt.Errorf("supervisor %s role has more power than sup.tenant_%s: %v", kind, kind, bad)
	}
	return nil
}

func requireAdminOrAuditor(a actor) error {
	if !a.IsAdmin() && a.Role != "auditor" {
		return errDenied
	}
	return nil
}

// GET /v1/security/overview
func (s *Service) securityOverview(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdminOrAuditor(a); err != nil {
		return err
	}
	var slug, state string
	var bin time.Duration
	if err := tx.QueryRow(ctx, `SELECT slug, state, tombstone_retention FROM bb.tenants WHERE id = $1`, a.TenantID).Scan(&slug, &state, &bin); err != nil {
		return err
	}
	var ready bool
	if err := tx.QueryRow(ctx, `SELECT pool.authz_ready()`).Scan(&ready); err != nil {
		return err
	}
	counts := map[string]int{}
	rows, err := tx.Query(ctx, `SELECT 'members_' || status, count(*)::int FROM bb.memberships GROUP BY status
		UNION ALL SELECT 'devices_' || state, count(*)::int FROM bb.devices GROUP BY state`)
	if err != nil {
		return err
	}
	for rows.Next() {
		var k string
		var n int
		if err := rows.Scan(&k, &n); err != nil {
			rows.Close()
			return err
		}
		counts[k] = n
	}
	if err := rows.Err(); err != nil {
		return err
	}
	// "configured" only: no connection is attempted here.
	sup := map[string]bool{"kill_switch": s.Sup != nil && s.Sup.Kill != nil, "audit_chain": s.Sup != nil && s.Sup.Audit != nil}
	writeJSON(w, http.StatusOK, map[string]any{
		"tenant":          map[string]any{"id": a.TenantID, "slug": slug, "state": state, "tombstone_retention_seconds": int64(bin.Seconds())},
		"authz_ready":     ready,
		"counts":          counts,
		"supervisor":      sup,
		"checked_at":      time.Now().UTC(),
		"rollback_anchor": "not_wired", // `control reconcile` runs with the anchor disabled (dev only); see docs/work/evidence/ROLLBACK.md
	})
	return nil
}

type Device struct {
	ID           string `json:"id"`
	MembershipID string `json:"membership_id"`
	DisplayName  string `json:"display_name"`
	KeyAssurance string `json:"key_assurance"`
	State        string `json:"state"`
}

// GET /v1/devices (owner/admin)
func (s *Service) listDevices(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT d.id::text, d.membership_id::text, coalesce(m.display_name, ''), d.key_assurance, d.state
		FROM bb.devices d JOIN bb.memberships m ON m.tenant_id = d.tenant_id AND m.id = d.membership_id ORDER BY d.state, d.id LIMIT 1000`)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Device])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// POST /v1/devices/{id}/state {state}: approve, suspend or revoke a device
// (owner/admin) through the ledger (device.state); bb.apply_entry decides
// which transitions are allowed (CONFLICT otherwise).
func (s *Service) setDeviceState(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		State string `json:"state"`
	}
	if err := decode(r, &in); err != nil || !slices.Contains([]string{"approved", "suspended", "revoked"}, in.State) {
		return errInvalid
	}
	var cur, holder, holderRole string
	if err := tx.QueryRow(ctx, `SELECT d.state, d.membership_id::text, m.role FROM bb.devices d
		JOIN bb.memberships m ON m.tenant_id = d.tenant_id AND m.id = d.membership_id WHERE d.id = $1`, id).Scan(&cur, &holder, &holderRole); err != nil {
		return err
	}
	// Separation of duties: nobody changes the state of their own device, and
	// only an owner changes an owner's device.
	// TODO(desktop #34): call the Lifecycle device-approval function that binds
	// membership, identity and key thumbprint once it is on main.
	if holder == a.MembershipID || (holderRole == "owner" && a.Role != "owner") {
		return errDenied
	}
	if cur == in.State || cur == "revoked" {
		return errConflict
	}
	if err := audit(ctx, tx, a, "device.state", "device", id); err != nil {
		return err
	}
	a.track(ledger.DeviceState, id, in.State)
	a.andThen(func(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
		var d Device
		if err := tx.QueryRow(ctx, `SELECT d.id::text, d.membership_id::text, coalesce(m.display_name, ''), d.key_assurance, d.state
			FROM bb.devices d JOIN bb.memberships m ON m.tenant_id = d.tenant_id AND m.id = d.membership_id WHERE d.id = $1`, id).
			Scan(&d.ID, &d.MembershipID, &d.DisplayName, &d.KeyAssurance, &d.State); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, d)
		return nil
	})
	return nil
}

// GET /v1/policies (owner/admin): document access policies, read only.
func (s *Service) listPolicies(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	type policy struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Version int    `json:"version"`
	}
	rows, err := tx.Query(ctx, `SELECT id::text, name, version FROM bb.policies ORDER BY name, id LIMIT 500`)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[policy])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// maxChain bounds the chain one request verifies (the database caps at 100000).
const maxChain = 50000

var agentSubjectRe = regexp.MustCompile(`^[A-Za-z0-9._:@/-]{1,200}$`)

// POST /v1/security/kill {subject?}: the Supervisor kill switch for one agent
// subject, or the whole tenant when subject is empty (owner/admin, recent MFA).
// It calls sup.tenant_kill with a role bound to this tenant only (the tenant
// comes from the caller's membership, never from the body); that function
// writes the acting membership id into the Supervisor audit chain in the same
// transaction as the kill. The API's own audit event is written in the
// request transaction BEFORE the call; if the request transaction fails after
// the kill, the kill stays in effect (the safe direction) and the Supervisor
// chain still records who engaged it. Lifting a kill is not offered here: it
// is an operator action with the Supervisor admin tooling.
func (s *Service) killSwitch(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	var in struct {
		Subject string `json:"subject"`
	}
	if err := decode(r, &in); err != nil || (in.Subject != "" && !agentSubjectRe.MatchString(in.Subject)) {
		return errInvalid
	}
	if s.Sup == nil || s.Sup.Kill == nil {
		return fail(apierr.DependencyUnavailable)
	}
	if err := audit(ctx, tx, a, "agent.kill", "tenant", a.TenantID); err != nil {
		return err
	}
	var seq int64
	if err := s.Sup.Kill.QueryRow(ctx, `SELECT sup.tenant_kill($1, $2, $3)`, a.TenantID, nullable(in.Subject), a.MembershipID).Scan(&seq); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"tenant_id": a.TenantID, "subject": in.Subject, "killed": true, "audit_seq": seq})
	return nil
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// GET /v1/security/agent-audit (owner/admin/auditor): verifies this tenant's
// Supervisor audit hash chain (supervisor.VerifyChain, no external anchor)
// through sup.tenant_audit (a role bound to this tenant) and returns the result and the latest
// events (kinds and times only).
func (s *Service) agentAudit(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdminOrAuditor(a); err != nil {
		return err
	}
	if s.Sup == nil || s.Sup.Audit == nil {
		return fail(apierr.DependencyUnavailable)
	}
	rows, err := s.Sup.Audit.Query(ctx, `SELECT $1::text, seq, payload, prev_hash, hash FROM sup.tenant_audit($1, $2)`, a.TenantID, maxChain+1)
	if err != nil {
		return err
	}
	entries, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (supervisor.AuditEntry, error) {
		var e supervisor.AuditEntry
		return e, r.Scan(&e.Tenant, &e.Seq, &e.Payload, &e.PrevHash, &e.Hash)
	})
	if err != nil {
		return err
	}
	out := map[string]any{"entries": len(entries), "verified": true, "head": nil, "error": nil}
	if len(entries) > maxChain {
		out["verified"], out["error"], out["entries"] = false, "chain longer than this console verifies; use cmd/bbauditverify", maxChain
		entries = entries[len(entries)-100:]
	} else if len(entries) > 0 {
		h, verr := supervisor.VerifyChain(entries, nil)
		if verr != nil {
			out["verified"], out["error"] = false, "chain verification failed"
		} else {
			out["head"] = map[string]any{"seq": h.Seq, "hash": hex.EncodeToString(h.Hash)}
		}
	}
	type ev struct {
		Seq     int64  `json:"seq"`
		Kind    string `json:"kind"`
		Subject string `json:"subject"`
		At      string `json:"at"`
	}
	recent := []ev{}
	for i := len(entries) - 1; i >= 0 && len(recent) < 100; i-- {
		e, err := supervisor.DecodeEvent(entries[i].Payload)
		if err != nil {
			continue
		}
		x := ev{Seq: entries[i].Seq, Kind: e.Kind, At: e.At}
		if e.Subject != nil {
			x.Subject = *e.Subject
		}
		recent = append(recent, x)
	}
	out["recent"] = recent
	writeJSON(w, http.StatusOK, out)
	return nil
}
