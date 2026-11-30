package pool

import (
	"context"
	"encoding/hex"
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

// SupervisorAccess holds pools logged in as the Supervisor's database roles
// (supervisor.RoleAdmin: kill/unkill; supervisor.RoleAuditor: read the audit
// chain). Either may be nil: the routes then answer DEPENDENCY_UNAVAILABLE.
type SupervisorAccess struct {
	Admin, Auditor *pgxpool.Pool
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
	sup := map[string]bool{"kill_switch": s.Sup != nil && s.Sup.Admin != nil, "audit_chain": s.Sup != nil && s.Sup.Auditor != nil}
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
	var cur string
	if err := tx.QueryRow(ctx, `SELECT state FROM bb.devices WHERE id = $1`, id).Scan(&cur); err != nil {
		return err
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

var agentSubjectRe = regexp.MustCompile(`^[A-Za-z0-9._:@/-]{1,200}$`)

// POST /v1/security/kill | /v1/security/unkill {subject?}: the Supervisor
// kill switch for one agent subject, or the whole tenant when subject is
// empty (owner/admin). The switch is the Supervisor's own definer function,
// called with its admin database role; this tenant only (the tenant comes from
// the caller's membership, never from the body). The audit event is written
// first in the request transaction; if the switch call fails, the transaction
// rolls back. A COMMIT failure after a successful kill leaves the kill in
// effect (the safe direction).
func (s *Service) killSwitch(engage bool) tenantHandler {
	return func(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
		if err := requireAdmin(a); err != nil {
			return err
		}
		var in struct {
			Subject string `json:"subject"`
		}
		if err := decode(r, &in); err != nil || (in.Subject != "" && !agentSubjectRe.MatchString(in.Subject)) {
			return errInvalid
		}
		if s.Sup == nil || s.Sup.Admin == nil {
			return fail(apierr.DependencyUnavailable)
		}
		action := "agent.kill"
		fn := `SELECT sup.kill($1, $2)`
		if !engage {
			action, fn = "agent.unkill", `SELECT sup.unkill($1, $2)`
		}
		if err := audit(ctx, tx, a, action, "tenant", a.TenantID); err != nil {
			return err
		}
		if _, err := s.Sup.Admin.Exec(ctx, fn, a.TenantID, nullable(in.Subject)); err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"tenant_id": a.TenantID, "subject": in.Subject, "killed": engage})
		return nil
	}
}

func nullable(s string) any {
	if s == "" {
		return nil
	}
	return s
}

// GET /v1/security/agent-audit (owner/admin/auditor): verifies this tenant's
// Supervisor audit hash chain (supervisor.VerifyChain, no external anchor)
// with the Supervisor's auditor role and returns the result and the latest
// events (kinds and times only).
func (s *Service) agentAudit(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdminOrAuditor(a); err != nil {
		return err
	}
	if s.Sup == nil || s.Sup.Auditor == nil {
		return fail(apierr.DependencyUnavailable)
	}
	rows, err := s.Sup.Auditor.Query(ctx, `SELECT tenant_id::text, seq, payload, prev_hash, hash FROM sup.audit WHERE tenant_id = $1 ORDER BY seq`, a.TenantID)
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
	if len(entries) > 0 {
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
