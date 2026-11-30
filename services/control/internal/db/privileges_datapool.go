package db

import "fmt"

// Runtime privileges for schema pool (migration 0100, workstream D). Revoked
// first, then granted exactly. No DELETE anywhere. pool.invitation_tokens,
// pool.subject_tenants and pool.rate_buckets get nothing: they are reachable only through the
// SECURITY DEFINER functions below. Column-level UPDATE grants keep immutable
// columns immutable even before the guard triggers run.
var poolPrivileges = map[string]string{
	"datasets":               "SELECT, INSERT",
	"folders":                "SELECT, INSERT",
	"asset_meta":             "SELECT, INSERT",
	"room_meta":              "SELECT, INSERT",
	"room_folders":           "SELECT, INSERT",
	"room_versions":          "SELECT, INSERT (tenant_id, room_id, seq), UPDATE (published_at, published_by)",
	"room_items":             "SELECT, INSERT (tenant_id, room_id, room_version_id, asset_id, room_folder_id), UPDATE (removed_at, room_folder_id)",
	"nda_acceptances":        "SELECT", // written only by pool.redeem_invitation
	"invitation_revocations": "SELECT, INSERT",
	"uploads":                "SELECT, INSERT, UPDATE (state, claimed_at)",
	"questions":              "SELECT, INSERT (tenant_id, room_id, asset_id, asked_by, body)",
	"answers":                "SELECT, INSERT (tenant_id, question_id, author_id, body), UPDATE (approved_by, approved_at)",
}

// PoolFunctions are the SECURITY DEFINER entry points of schema pool the runtime may call.
var PoolFunctions = []string{
	"pool.subject_tenant_ids()",
	"pool.redeem_invitation(bytea, boolean, text)",
	"pool.authz_ready()",
	"pool.rate_take(bytea, integer, integer, boolean)",
	"pool.set_ingestion_mode(uuid, text, integer)",
}

func init() {
	extraAppGrants = append(extraAppGrants, func(r string) []string {
		s := []string{
			"REVOKE ALL ON ALL TABLES IN SCHEMA pool FROM " + r,
			"REVOKE ALL ON ALL FUNCTIONS IN SCHEMA pool FROM " + r,
			"GRANT USAGE ON SCHEMA pool TO " + r,
		}
		// bb.invitations: the runtime only needs a row lock (revocation vs
		// redemption). UPDATE (redeemed_at) allows FOR UPDATE but no effective
		// write: redeemed_at alone cannot change (CHECK with redeemed_by, and
		// pool.guard_invitation). Redemption itself runs as the definer.
		s = append(s, "REVOKE UPDATE ON bb.invitations FROM "+r, "GRANT UPDATE (redeemed_at) ON bb.invitations TO "+r)
		for _, fn := range PoolFunctions {
			s = append(s, "GRANT EXECUTE ON FUNCTION "+fn+" TO "+r)
		}
		for tbl, priv := range poolPrivileges {
			s = append(s, fmt.Sprintf("GRANT %s ON pool.%s TO %s", priv, tbl, r))
		}
		return s
	})
}
