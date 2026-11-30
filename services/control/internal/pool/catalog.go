package pool

import (
	"context"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
)

// POOL-01. Authorization for catalog metadata (the acceptance criterion is
// "a user sees only authorized metadata and counts"):
//   - owner/admin: every non-purged asset of the tenant;
//   - member: active assets they own, or hold an unrevoked, unexpired grant with
//     the "metadata" action on;
//   - guest/auditor: no catalog access (guests see room documents only).
//
// visibleAsset is the ONE predicate used by every list, count and get. It
// expects $1 = membership id, $2 = is-admin.
const visibleAsset = `(a.lifecycle <> 'purged' AND ($2::bool OR (a.lifecycle = 'active' AND (a.owner_id = $1::uuid OR EXISTS (
	SELECT 1 FROM bb.grants g WHERE g.asset_id = a.id AND g.membership_id = $1::uuid
	  AND g.created_seq IS NOT NULL AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > now()) AND 'metadata' = ANY (g.actions))))))`

type Workspace struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	IngestionMode string `json:"ingestion_mode"` // scanned | opaque (client-side encrypted uploads)
}

type Member struct {
	MembershipID string `json:"membership_id"`
	Role         string `json:"role"`
	DisplayName  string `json:"display_name"`
	Status       string `json:"status"`
}

type Dataset struct {
	ID          string    `json:"id"`
	WorkspaceID string    `json:"workspace_id"`
	Name        string    `json:"name"`
	Description string    `json:"description"`
	CreatedAt   time.Time `json:"created_at"`
	AssetCount  int       `json:"asset_count"`
}

type Folder struct {
	ID         string  `json:"id"`
	DatasetID  string  `json:"dataset_id"`
	ParentID   *string `json:"parent_id"`
	Name       string  `json:"name"`
	AssetCount int     `json:"asset_count"`
}

type Provenance struct {
	Source string `json:"source"`
	Note   string `json:"note"`
}

type Asset struct {
	ID                string     `json:"id"`
	DatasetID         string     `json:"dataset_id"`
	FolderID          *string    `json:"folder_id"`
	Name              string     `json:"name"`
	ContentType       string     `json:"content_type"`
	Classification    string     `json:"classification"`
	Lifecycle         string     `json:"lifecycle"`
	OwnerMembershipID string     `json:"owner_membership_id"`
	Tags              []string   `json:"tags"`
	Provenance        Provenance `json:"provenance"`
	RetentionUntil    *string    `json:"retention_until"`
	LegalHold         bool       `json:"legal_hold"`
	PurgeAfter        *time.Time `json:"purge_after"`
	CreatedAt         time.Time  `json:"created_at"`
	// CanOpen (listings only): the caller passes the download decision for this
	// asset (admins: active assets; others: Lifecycle.AccessAllowedAsTx view).
	CanOpen *bool `json:"can_open,omitempty"`
}

type Grant struct {
	ID           string     `json:"id"`
	AssetID      string     `json:"asset_id"`
	MembershipID string     `json:"membership_id"`
	Actions      []string   `json:"actions"`
	ExpiresAt    *time.Time `json:"expires_at"`
	RevokedAt    *time.Time `json:"revoked_at"`
}

func requireCatalog(a actor) error {
	if !a.catalogUser() {
		return errDenied
	}
	return nil
}

func requireAdmin(a actor) error {
	if !a.IsAdmin() {
		return errDenied
	}
	return nil
}

func (s *Service) listWorkspaces(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireCatalog(a); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, name, ingestion_mode FROM bb.workspaces ORDER BY name, id`)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Workspace])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

func (s *Service) listMembers(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, role, coalesce(display_name, ''), status FROM bb.memberships ORDER BY role, id LIMIT 1000`)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Member])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

func (s *Service) createDataset(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	var in struct {
		WorkspaceID string `json:"workspace_id"`
		Name        string `json:"name"`
		Description string `json:"description"`
	}
	if err := decode(r, &in); err != nil || !validUUID(in.WorkspaceID) || !validName(in.Name, 200) || len(in.Description) > 2000 {
		return errInvalid
	}
	var d Dataset
	err := tx.QueryRow(ctx, `INSERT INTO pool.datasets(tenant_id, workspace_id, name, description, created_by)
		VALUES ((SELECT bb.current_tenant()), $1, $2, $3, $4)
		RETURNING id::text, workspace_id::text, name, description, created_at`,
		in.WorkspaceID, in.Name, in.Description, a.MembershipID).Scan(&d.ID, &d.WorkspaceID, &d.Name, &d.Description, &d.CreatedAt)
	if err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "dataset.create", "tenant", a.TenantID); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, d)
	return nil
}

const datasetCols = `d.id::text, d.workspace_id::text, d.name, d.description, d.created_at,
	(SELECT count(*) FROM pool.asset_meta m JOIN bb.assets a ON a.tenant_id = m.tenant_id AND a.id = m.asset_id
	  WHERE m.dataset_id = d.id AND ` + visibleAsset + `)::int`

// datasetVisible: admins see every dataset; members only datasets holding at
// least one asset they may see (names and descriptions are metadata too).
const datasetVisible = `($2::bool OR EXISTS (SELECT 1 FROM pool.asset_meta m JOIN bb.assets a ON a.tenant_id = m.tenant_id AND a.id = m.asset_id
	  WHERE m.dataset_id = d.id AND ` + visibleAsset + `))`

func (s *Service) listDatasets(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireCatalog(a); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT `+datasetCols+` FROM pool.datasets d WHERE `+datasetVisible+` ORDER BY d.name, d.id LIMIT 500`, a.MembershipID, a.IsAdmin())
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Dataset])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

func (s *Service) getDataset(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireCatalog(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT `+datasetCols+` FROM pool.datasets d WHERE d.id = $3 AND `+datasetVisible+``, a.MembershipID, a.IsAdmin(), id)
	if err != nil {
		return err
	}
	d, err := pgx.CollectExactlyOneRow(rows, pgx.RowToStructByPos[Dataset])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, d)
	return nil
}

func (s *Service) createFolder(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	ds, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Name     string  `json:"name"`
		ParentID *string `json:"parent_id"`
	}
	if err := decode(r, &in); err != nil || !validName(in.Name, 200) || (in.ParentID != nil && !validUUID(*in.ParentID)) {
		return errInvalid
	}
	f := Folder{}
	err = tx.QueryRow(ctx, `INSERT INTO pool.folders(tenant_id, dataset_id, parent_id, name)
		VALUES ((SELECT bb.current_tenant()), $1, $2, $3) RETURNING id::text, dataset_id::text, parent_id::text, name`,
		ds, in.ParentID, in.Name).Scan(&f.ID, &f.DatasetID, &f.ParentID, &f.Name)
	if err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "folder.create", "tenant", a.TenantID); err != nil { // the contract has no folder target type
		return err
	}
	writeJSON(w, http.StatusCreated, f)
	return nil
}

func (s *Service) listFolders(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireCatalog(a); err != nil {
		return err
	}
	ds, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var exists bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pool.datasets d WHERE d.id = $3 AND `+datasetVisible+`)`,
		a.MembershipID, a.IsAdmin(), ds).Scan(&exists); err != nil {
		return err
	}
	if !exists {
		return errNotFound
	}
	rows, err := tx.Query(ctx, `SELECT f.id::text, f.dataset_id::text, f.parent_id::text, f.name,
		(SELECT count(*) FROM pool.asset_meta m JOIN bb.assets a ON a.tenant_id = m.tenant_id AND a.id = m.asset_id
		  WHERE m.folder_id = f.id AND `+visibleAsset+`)::int
		FROM pool.folders f WHERE f.dataset_id = $3 AND ($2::bool OR EXISTS (SELECT 1 FROM pool.asset_meta m JOIN bb.assets a
		  ON a.tenant_id = m.tenant_id AND a.id = m.asset_id WHERE m.folder_id = f.id AND `+visibleAsset+`)) ORDER BY f.name, f.id LIMIT 1000`, a.MembershipID, a.IsAdmin(), ds)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Folder])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

var (
	tagRe         = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)
	contentTypeRe = regexp.MustCompile(`^[a-z0-9][a-z0-9.+-]*/[a-z0-9][a-z0-9.+-]*$`)
	ctrlRe        = regexp.MustCompile(`[\x00-\x1f\x7f]`)
)

func validName(s string, max int) bool {
	return len(s) >= 1 && len(s) <= max && !ctrlRe.MatchString(s)
}

func validFileName(s string) bool {
	return validName(s, 255) && !regexp.MustCompile(`[/\\]`).MatchString(s)
}

func (s *Service) createAsset(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireCatalog(a); err != nil {
		return err
	}
	var in struct {
		DatasetID      string     `json:"dataset_id"`
		FolderID       *string    `json:"folder_id"`
		Name           string     `json:"name"`
		ContentType    string     `json:"content_type"`
		Classification string     `json:"classification"`
		Tags           []string   `json:"tags"`
		Provenance     Provenance `json:"provenance"`
		RetentionUntil *string    `json:"retention_until"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	if in.Classification == "" {
		in.Classification = "internal"
	}
	if in.Tags == nil {
		in.Tags = []string{}
	}
	slices.Sort(in.Tags)
	in.Tags = slices.Compact(in.Tags)
	ok := validUUID(in.DatasetID) && (in.FolderID == nil || validUUID(*in.FolderID)) && validFileName(in.Name) &&
		len(in.ContentType) <= 127 && contentTypeRe.MatchString(in.ContentType) &&
		slices.Contains([]string{"public", "internal", "confidential", "restricted"}, in.Classification) &&
		len(in.Tags) <= 32 && !slices.ContainsFunc(in.Tags, func(t string) bool { return !tagRe.MatchString(t) }) &&
		slices.Contains([]string{"upload", "import", "connector", "manual"}, in.Provenance.Source) &&
		len(in.Provenance.Note) <= 500 && !ctrlRe.MatchString(in.Provenance.Note)
	if in.RetentionUntil != nil {
		_, err := time.Parse(time.DateOnly, *in.RetentionUntil)
		ok = ok && err == nil
	}
	if !ok {
		return errInvalid
	}
	// The dataset must exist in this tenant, be VISIBLE to the caller (the same
	// datasetVisible predicate as every read: admins, or members who already
	// see an asset in it) and supply the workspace. A hidden dataset is
	// NOT_FOUND, so creating into it cannot confirm that it exists.
	var ws string
	if err := tx.QueryRow(ctx, `SELECT d.workspace_id::text FROM pool.datasets d WHERE d.id = $3 AND `+datasetVisible,
		a.MembershipID, a.IsAdmin(), in.DatasetID).Scan(&ws); err != nil {
		return err
	}
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO bb.assets(tenant_id, workspace_id, owner_id, classification)
		VALUES ((SELECT bb.current_tenant()), $1, $2, $3) RETURNING id::text`, ws, a.MembershipID, in.Classification).Scan(&id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO pool.asset_meta(tenant_id, asset_id, dataset_id, folder_id, name, content_type, tags,
		provenance_source, provenance_note, retention_until)
		VALUES ((SELECT bb.current_tenant()), $1, $2, $3, $4, $5, $6, $7, $8, $9::date)`,
		id, in.DatasetID, in.FolderID, in.Name, in.ContentType, in.Tags, in.Provenance.Source, in.Provenance.Note, in.RetentionUntil); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "asset.create", "asset", id); err != nil {
		return err
	}
	respond := func(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
		as, err := loadAsset(ctx, tx, a, id)
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusCreated, as)
		return nil
	}
	if in.RetentionUntil == nil {
		return respond(ctx, tx, a, w, r)
	}
	// The records-retention floor lives in bb.assets.retain_until (DATA-04:
	// no tombstone or purge before it, only the privileged path can shorten
	// it) and is a tracked change, applied in this same transaction (OpTx):
	// asset and floor commit together, or neither does.
	floor, err := retentionFloor(*in.RetentionUntil)
	if err != nil {
		return errInvalid
	}
	a.track(ledger.AssetRetention, id, micros(floor))
	a.andThen(respond)
	return nil
}

const assetCols = `a.id::text, m.dataset_id::text, m.folder_id::text, m.name, m.content_type, a.classification, a.lifecycle,
	a.owner_id::text, m.tags, m.provenance_source, m.provenance_note,
	to_char((a.retain_until - interval '1 microsecond') AT TIME ZONE 'UTC', 'YYYY-MM-DD'), a.legal_hold, a.purge_after, m.created_at
	FROM pool.asset_meta m JOIN bb.assets a ON a.tenant_id = m.tenant_id AND a.id = m.asset_id`

func scanAsset(row pgx.CollectableRow) (Asset, error) {
	var x Asset
	err := row.Scan(&x.ID, &x.DatasetID, &x.FolderID, &x.Name, &x.ContentType, &x.Classification, &x.Lifecycle,
		&x.OwnerMembershipID, &x.Tags, &x.Provenance.Source, &x.Provenance.Note, &x.RetentionUntil, &x.LegalHold, &x.PurgeAfter, &x.CreatedAt)
	return x, err
}

func loadAsset(ctx context.Context, tx pgx.Tx, a actor, id string) (Asset, error) {
	rows, err := tx.Query(ctx, `SELECT `+assetCols+` WHERE a.id = $3 AND `+visibleAsset, a.MembershipID, a.IsAdmin(), id)
	if err != nil {
		return Asset{}, err
	}
	return pgx.CollectExactlyOneRow(rows, scanAsset)
}

func (s *Service) getAsset(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireCatalog(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	as, err := loadAsset(ctx, tx, a, id)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, as)
	return nil
}

// GET /v1/assets?dataset_id=&folder_id=&tag=&q=&limit=&cursor=  (+ total: the
// number of matching assets this caller may see, same predicate as the items).
func (s *Service) listAssets(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if !a.catalogUser() {
		return s.listOpenableAssets(ctx, tx, a, w, r)
	}
	q := r.URL.Query()
	ds, folder, tag, name := q.Get("dataset_id"), q.Get("folder_id"), q.Get("tag"), q.Get("q")
	if (ds != "" && !validUUID(ds)) || (folder != "" && !validUUID(folder)) || (tag != "" && !tagRe.MatchString(tag)) ||
		(name != "" && !validName(name, 100)) {
		return errInvalid
	}
	// q: case-insensitive substring of the name, LIKE metacharacters escaped.
	like := ""
	if name != "" {
		like = "%" + strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(name) + "%"
	}
	limit, err := pageLimit(r)
	if err != nil {
		return err
	}
	kind := "assets\x00" + ds + "\x00" + folder + "\x00" + tag + "\x00" + name
	after, err := s.parseCursor(a, kind, q.Get("cursor"))
	if err != nil {
		return err
	}
	filter := ` AND ($3 = '' OR m.dataset_id = nullif($3, '')::uuid) AND ($4 = '' OR m.folder_id = nullif($4, '')::uuid)
		AND ($5 = '' OR $5 = ANY (m.tags)) AND ($6 = '' OR m.name ILIKE $6)`
	var total int
	if err := tx.QueryRow(ctx, `SELECT count(*)::int FROM pool.asset_meta m JOIN bb.assets a ON a.tenant_id = m.tenant_id AND a.id = m.asset_id
		WHERE `+visibleAsset+filter, a.MembershipID, a.IsAdmin(), ds, folder, tag, like).Scan(&total); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT `+assetCols+` WHERE `+visibleAsset+filter+`
		AND ($7 = '' OR a.id > nullif($7, '')::uuid) ORDER BY a.id LIMIT $8`,
		a.MembershipID, a.IsAdmin(), ds, folder, tag, like, after, limit+1)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, scanAsset)
	if err != nil {
		return err
	}
	out := map[string]any{"total": total}
	if len(items) > limit {
		items = items[:limit]
		out["next_cursor"] = s.makeCursor(a, kind, items[limit-1].ID)
	}
	// visibility is wider than openability for members (metadata grants, own
	// assets): each item says whether the caller can open it, by the same
	// decision as the download, so clients grey out the others
	for i := range items {
		open := items[i].Lifecycle == "active"
		if open && !a.IsAdmin() {
			if open, err = s.Life.AccessAllowedAsTx(ctx, tx, a.TenantID, a.Issuer, a.Subject, items[i].ID, a.MembershipID, "view"); err != nil {
				return err
			}
		}
		items[i].CanOpen = &open
	}
	out["items"] = items
	writeJSON(w, http.StatusOK, out)
	return nil
}

func (s *Service) createGrant(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	asset, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		MembershipID string     `json:"membership_id"`
		Actions      []string   `json:"actions"`
		ExpiresAt    *time.Time `json:"expires_at"`
	}
	if err := decode(r, &in); err != nil || !validUUID(in.MembershipID) || len(in.Actions) == 0 || len(in.Actions) > 5 {
		return errInvalid
	}
	for _, x := range in.Actions {
		if !slices.Contains([]string{"metadata", "view", "download", "share", "write"}, x) {
			return errInvalid
		}
	}
	if in.ExpiresAt != nil && !in.ExpiresAt.After(time.Now()) {
		return errInvalid
	}
	if _, err := loadAsset(ctx, tx, a, asset); err != nil {
		return err
	}
	spec := db.GrantSpec{Asset: asset, Membership: in.MembershipID, Actions: in.Actions}
	if in.ExpiresAt != nil {
		spec.ExpiresAt = *in.ExpiresAt
	}
	// Every check is done. CreateGrantTx ledgers the creation (grant.create);
	// the audit event below needs the new id, so it follows: if it or the
	// commit fails, the wrapper abandons the grant (see tenant()).
	// grantee: an active membership of THIS tenant (RLS), checked before the
	// step-up so a foreign or unknown membership is NOT_FOUND for everyone
	var member bool
	if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bb.memberships WHERE id = $1 AND status = 'active')`, in.MembershipID).Scan(&member); err != nil {
		return err
	}
	if !member {
		return errNotFound
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	id, err := s.Life.CreateGrantTx(ctx, tx, a.TenantID, spec)
	if err != nil {
		return err
	}
	a.fx.created = append(a.fx.created, id)
	g := Grant{}
	if err := tx.QueryRow(ctx, `SELECT id::text, asset_id::text, membership_id::text, actions, expires_at, revoked_at FROM bb.grants WHERE id = $1`, id).
		Scan(&g.ID, &g.AssetID, &g.MembershipID, &g.Actions, &g.ExpiresAt, &g.RevokedAt); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "grant.create", "grant", g.ID); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, g)
	return nil
}

// maxOpenableScan bounds the assets checked per guest/auditor listing.
// ponytail: one online access decision per candidate (ledger + anchor); a
// page cursor over candidates if guests ever hold more grants than this.
const maxOpenableScan = 200

// listOpenableAssets: guests and auditors see exactly the assets they can
// OPEN (visibility == openability): an active asset grant with "view" that
// passes the same online decision as the download (Lifecycle.AccessAllowedAsTx
// view: grant + revocation ledger + anchor). A metadata-only grant is not
// listed. Filters and cursors are not offered (INVALID_REQUEST).
func (s *Service) listOpenableAssets(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	q := r.URL.Query()
	for _, k := range []string{"dataset_id", "folder_id", "tag", "q", "cursor"} {
		if q.Get(k) != "" {
			return errInvalid
		}
	}
	rows, err := tx.Query(ctx, `SELECT DISTINCT g.asset_id::text FROM bb.grants g JOIN bb.assets a ON a.tenant_id = g.tenant_id AND a.id = g.asset_id
		WHERE g.membership_id = $1::uuid AND g.created_seq IS NOT NULL AND g.revoked_at IS NULL
		  AND (g.expires_at IS NULL OR g.expires_at > now()) AND 'view' = ANY (g.actions) AND a.lifecycle = 'active'
		ORDER BY 1 LIMIT $2`, a.MembershipID, maxOpenableScan)
	if err != nil {
		return err
	}
	cands, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	var ok []string
	for _, id := range cands {
		allowed, err := s.Life.AccessAllowedAsTx(ctx, tx, a.TenantID, a.Issuer, a.Subject, id, a.MembershipID, "view")
		if err != nil {
			return err
		}
		if allowed {
			ok = append(ok, id)
		}
	}
	items := []Asset{}
	if len(ok) > 0 {
		rows, err := tx.Query(ctx, `SELECT `+assetCols+` WHERE a.id = ANY ($1::uuid[]) ORDER BY a.id`, ok)
		if err != nil {
			return err
		}
		if items, err = pgx.CollectRows(rows, scanAsset); err != nil {
			return err
		}
		for i := range items {
			items[i].CanOpen = &[]bool{true}[0]
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"total": len(items), "items": items})
	return nil
}

// PUT /v1/workspaces/{id}/ingestion-mode {mode}: owner only, recent MFA.
// "opaque" lets the BLACKBOX Desktop publish client-side encrypted versions
// in this workspace: the server can no longer scan their content (it checks
// structure only). "scanned" restores server-side scanning for new versions
// (refused while a ciphertext upload is in progress; published ciphertext
// versions stay). pool.set_ingestion_mode: row lock, tenant-bound (RLS).
func (s *Service) setIngestionMode(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if a.Role != "owner" {
		return errDenied
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		Mode string `json:"mode"`
	}
	if err := decode(r, &in); err != nil || (in.Mode != "scanned" && in.Mode != "opaque") {
		return errInvalid
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	var old string
	window := (&UploadConfig{}).transfer()
	if s.Uploads != nil {
		window = s.Uploads.transfer()
	}
	if err := tx.QueryRow(ctx, `SELECT pool.set_ingestion_mode($1, $2, $3)`, id, in.Mode, int(window.Seconds())).Scan(&old); err != nil {
		return err
	}
	result := "unchanged" // a no-op is not recorded as a change
	if old != in.Mode {
		result = "changed"
		if err := auditEventDetails(ctx, tx, a, "workspace.ingestion_mode", "workspace", id, "",
			map[string]string{"ingestion_mode_from": old, "ingestion_mode_to": in.Mode}); err != nil {
			return err
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"id": id, "ingestion_mode": in.Mode, "previous": old, "result": result})
	return nil
}
