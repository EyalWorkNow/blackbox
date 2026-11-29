package pool

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"
)

// ROOM-01. A room's documents are versioned: admins edit the single draft
// version, publication freezes it (DB guard triggers), and guests only ever see
// the LATEST PUBLISHED version. Guests reach a room only through an active
// room grant created by invitation redemption (ROOM-02).

// roomTemplates: folder key, display name.
var roomTemplates = map[string][][2]string{
	"investor_standard": {
		{"company", "Company"}, {"financial", "Financial"}, {"legal", "Legal"},
		{"ip", "Intellectual property"}, {"product", "Product"}, {"team", "Team"},
	},
	"empty": {},
}

type RoomFolder struct {
	ID       string `json:"id"`
	Key      string `json:"key"`
	Name     string `json:"name"`
	Position int    `json:"position"`
}

type RoomVersion struct {
	ID          string     `json:"id"`
	Seq         int        `json:"seq"`
	PublishedAt *time.Time `json:"published_at"`
}

type Room struct {
	ID               string       `json:"id"`
	WorkspaceID      string       `json:"workspace_id"`
	Name             string       `json:"name"`
	State            string       `json:"state"`
	Template         string       `json:"template"`
	NDARequired      bool         `json:"nda_required"`
	Folders          []RoomFolder `json:"folders"`
	PublishedVersion *RoomVersion `json:"published_version"`
	DraftVersion     *RoomVersion `json:"draft_version,omitempty"` // admins only
}

type RoomDocument struct {
	AssetID        string `json:"asset_id"`
	FolderID       string `json:"folder_id"`
	Name           string `json:"name"`
	ContentType    string `json:"content_type"`
	Classification string `json:"classification"`
}

// roomAccess: admins may manage every room of the tenant; anyone else needs an
// active (unrevoked, unexpired) room grant with "view", the room must not be
// closed and must have a published version. Otherwise NOT_FOUND.
func roomAccess(ctx context.Context, tx pgx.Tx, a actor, room string) error {
	var ok bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM bb.rooms r WHERE r.id = $1 AND ($3::bool OR (
		r.state <> 'closed'
		AND EXISTS (SELECT 1 FROM pool.room_versions v WHERE v.room_id = r.id AND v.published_at IS NOT NULL)
		AND EXISTS (SELECT 1 FROM bb.grants g WHERE g.room_id = r.id AND g.membership_id = $2
		            AND g.created_seq IS NOT NULL AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > now()) AND 'view' = ANY (g.actions)))))`,
		room, a.MembershipID, a.IsAdmin()).Scan(&ok)
	if err != nil {
		return err
	}
	if !ok {
		return errNotFound
	}
	return nil
}

// latestPublished returns the newest published version of the room.
func latestPublished(ctx context.Context, tx pgx.Tx, room string) (*RoomVersion, error) {
	v := RoomVersion{}
	err := tx.QueryRow(ctx, `SELECT id::text, seq, published_at FROM pool.room_versions
		WHERE room_id = $1 AND published_at IS NOT NULL ORDER BY seq DESC LIMIT 1`, room).Scan(&v.ID, &v.Seq, &v.PublishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &v, err
}

func draftVersion(ctx context.Context, tx pgx.Tx, room string) (*RoomVersion, error) {
	v := RoomVersion{}
	err := tx.QueryRow(ctx, `SELECT id::text, seq, published_at FROM pool.room_versions
		WHERE room_id = $1 AND published_at IS NULL`, room).Scan(&v.ID, &v.Seq, &v.PublishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, nil
	}
	return &v, err
}

func loadRoom(ctx context.Context, tx pgx.Tx, a actor, id string) (Room, error) {
	if err := roomAccess(ctx, tx, a, id); err != nil {
		return Room{}, err
	}
	rm := Room{}
	err := tx.QueryRow(ctx, `SELECT r.id::text, r.workspace_id::text, r.name, r.state, m.template, m.nda_required
		FROM bb.rooms r JOIN pool.room_meta m ON m.tenant_id = r.tenant_id AND m.room_id = r.id WHERE r.id = $1`, id).
		Scan(&rm.ID, &rm.WorkspaceID, &rm.Name, &rm.State, &rm.Template, &rm.NDARequired)
	if err != nil {
		return rm, err
	}
	rows, err := tx.Query(ctx, `SELECT id::text, key, name, position FROM pool.room_folders WHERE room_id = $1 ORDER BY position, id`, id)
	if err != nil {
		return rm, err
	}
	if rm.Folders, err = pgx.CollectRows(rows, pgx.RowToStructByPos[RoomFolder]); err != nil {
		return rm, err
	}
	if rm.PublishedVersion, err = latestPublished(ctx, tx, id); err != nil {
		return rm, err
	}
	if a.IsAdmin() {
		rm.DraftVersion, err = draftVersion(ctx, tx, id)
	}
	return rm, err
}

func (s *Service) createRoom(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	var in struct {
		WorkspaceID string `json:"workspace_id"`
		Name        string `json:"name"`
		Template    string `json:"template"`
		NDARequired *bool  `json:"nda_required"`
	}
	if err := decode(r, &in); err != nil {
		return err
	}
	folders, okT := roomTemplates[in.Template]
	if !okT || !validUUID(in.WorkspaceID) || !validName(in.Name, 200) || in.NDARequired == nil {
		return errInvalid // nda_required must be an explicit decision
	}
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO bb.rooms(tenant_id, workspace_id, name) VALUES ((SELECT bb.current_tenant()), $1, $2)
		RETURNING id::text`, in.WorkspaceID, in.Name).Scan(&id); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO pool.room_meta(tenant_id, room_id, template, nda_required, created_by)
		VALUES ((SELECT bb.current_tenant()), $1, $2, $3, $4)`, id, in.Template, *in.NDARequired, a.MembershipID); err != nil {
		return err
	}
	for i, f := range folders {
		if _, err := tx.Exec(ctx, `INSERT INTO pool.room_folders(tenant_id, room_id, key, name, position)
			VALUES ((SELECT bb.current_tenant()), $1, $2, $3, $4)`, id, f[0], f[1], i); err != nil {
			return err
		}
	}
	if _, err := tx.Exec(ctx, `INSERT INTO pool.room_versions(tenant_id, room_id, seq) VALUES ((SELECT bb.current_tenant()), $1, 1)`, id); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "room.create", "room", id); err != nil {
		return err
	}
	rm, err := loadRoom(ctx, tx, a, id)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, rm)
	return nil
}

func (s *Service) listRooms(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	// Same predicate as roomAccess, evaluated per room.
	rows, err := tx.Query(ctx, `SELECT r.id::text FROM bb.rooms r WHERE $2::bool OR (
		r.state <> 'closed'
		AND EXISTS (SELECT 1 FROM pool.room_versions v WHERE v.room_id = r.id AND v.published_at IS NOT NULL)
		AND EXISTS (SELECT 1 FROM bb.grants g WHERE g.room_id = r.id AND g.membership_id = $1
		            AND g.created_seq IS NOT NULL AND g.revoked_at IS NULL AND (g.expires_at IS NULL OR g.expires_at > now()) AND 'view' = ANY (g.actions)))
		ORDER BY r.name, r.id LIMIT 200`, a.MembershipID, a.IsAdmin())
	if err != nil {
		return err
	}
	ids, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	items := []Room{}
	for _, id := range ids {
		rm, err := loadRoom(ctx, tx, a, id)
		if err != nil {
			return err
		}
		items = append(items, rm)
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

func (s *Service) getRoom(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	rm, err := loadRoom(ctx, tx, a, id)
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, rm)
	return nil
}

// GET /v1/rooms/{id}/documents?version=published|draft  (draft: admins only)
func (s *Service) listRoomDocuments(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if err := roomAccess(ctx, tx, a, id); err != nil {
		return err
	}
	var v *RoomVersion
	switch r.URL.Query().Get("version") {
	case "", "published":
		v, err = latestPublished(ctx, tx, id)
	case "draft":
		if !a.IsAdmin() {
			return errNotFound
		}
		v, err = draftVersion(ctx, tx, id)
	default:
		return errInvalid
	}
	if err != nil {
		return err
	}
	if v == nil {
		return errNotFound
	}
	rows, err := tx.Query(ctx, `SELECT i.asset_id::text, i.room_folder_id::text, m.name, m.content_type, a.classification
		FROM pool.room_items i
		JOIN pool.asset_meta m ON m.tenant_id = i.tenant_id AND m.asset_id = i.asset_id
		JOIN bb.assets a ON a.tenant_id = i.tenant_id AND a.id = i.asset_id
		WHERE i.room_version_id = $1 AND i.removed_at IS NULL AND a.lifecycle = 'active'
		ORDER BY m.name, i.asset_id`, v.ID)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[RoomDocument])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"version": v, "items": items})
	return nil
}

// ensureDraft returns the room's draft, creating it from the latest published
// version (same items) when there is none.
func ensureDraft(ctx context.Context, tx pgx.Tx, room string) (string, error) {
	// Serialize draft creation/publication per room.
	if _, err := tx.Exec(ctx, `SELECT 1 FROM bb.rooms WHERE id = $1 FOR UPDATE`, room); err != nil {
		return "", err
	}
	d, err := draftVersion(ctx, tx, room)
	if err != nil || d != nil {
		if d != nil {
			return d.ID, nil
		}
		return "", err
	}
	p, err := latestPublished(ctx, tx, room)
	if err != nil {
		return "", err
	}
	var id string
	if err := tx.QueryRow(ctx, `INSERT INTO pool.room_versions(tenant_id, room_id, seq)
		VALUES ((SELECT bb.current_tenant()), $1, (SELECT coalesce(max(seq), 0) + 1 FROM pool.room_versions WHERE room_id = $1))
		RETURNING id::text`, room).Scan(&id); err != nil {
		return "", err
	}
	if p != nil {
		if _, err := tx.Exec(ctx, `INSERT INTO pool.room_items(tenant_id, room_id, room_version_id, asset_id, room_folder_id)
			SELECT tenant_id, room_id, $2, asset_id, room_folder_id FROM pool.room_items
			WHERE room_version_id = $1 AND removed_at IS NULL`, p.ID, id); err != nil {
			return "", err
		}
	}
	return id, nil
}

func (s *Service) addRoomDocument(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	room, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		AssetID  string `json:"asset_id"`
		FolderID string `json:"folder_id"`
	}
	if err := decode(r, &in); err != nil || !validUUID(in.AssetID) || !validUUID(in.FolderID) {
		return errInvalid
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
		return err
	}
	if _, err := loadAsset(ctx, tx, a, in.AssetID); err != nil {
		return err
	}
	draft, err := ensureDraft(ctx, tx, room)
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO pool.room_items(tenant_id, room_id, room_version_id, asset_id, room_folder_id)
		VALUES ((SELECT bb.current_tenant()), $1, $2, $3, $4)
		ON CONFLICT (tenant_id, room_version_id, asset_id) DO UPDATE SET removed_at = NULL, room_folder_id = EXCLUDED.room_folder_id`,
		room, draft, in.AssetID, in.FolderID); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "room.document_add", "room", room); err != nil {
		return err
	}
	return s.writeDraftDoc(ctx, tx, w, draft, in.AssetID, http.StatusCreated)
}

func (s *Service) writeDraftDoc(ctx context.Context, tx pgx.Tx, w http.ResponseWriter, draft, asset string, status int) error {
	var d RoomDocument
	err := tx.QueryRow(ctx, `SELECT i.asset_id::text, i.room_folder_id::text, m.name, m.content_type, a.classification
		FROM pool.room_items i JOIN pool.asset_meta m ON m.tenant_id = i.tenant_id AND m.asset_id = i.asset_id
		JOIN bb.assets a ON a.tenant_id = i.tenant_id AND a.id = i.asset_id
		WHERE i.room_version_id = $1 AND i.asset_id = $2`, draft, asset).
		Scan(&d.AssetID, &d.FolderID, &d.Name, &d.ContentType, &d.Classification)
	if err != nil {
		return err
	}
	writeJSON(w, status, d)
	return nil
}

func (s *Service) removeRoomDocument(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	room, err := pathID(r, "id")
	if err != nil {
		return err
	}
	asset, err := pathID(r, "asset")
	if err != nil {
		return err
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
		return err
	}
	draft, err := ensureDraft(ctx, tx, room)
	if err != nil {
		return err
	}
	tag, err := tx.Exec(ctx, `UPDATE pool.room_items SET removed_at = now()
		WHERE room_version_id = $1 AND asset_id = $2 AND removed_at IS NULL`, draft, asset)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return errNotFound
	}
	if err := audit(ctx, tx, a, "room.document_remove", "room", room); err != nil {
		return err
	}
	return s.writeDraftDoc(ctx, tx, w, draft, asset, http.StatusOK)
}

func (s *Service) publishRoom(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	room, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if err := roomAccess(ctx, tx, a, room); err != nil {
		return err
	}
	var state string
	if err := tx.QueryRow(ctx, `SELECT state FROM bb.rooms WHERE id = $1 FOR UPDATE`, room).Scan(&state); err != nil {
		return err
	}
	if state == "closed" {
		return errConflict
	}
	v := RoomVersion{}
	err = tx.QueryRow(ctx, `UPDATE pool.room_versions SET published_at = now(), published_by = $2
		WHERE room_id = $1 AND published_at IS NULL RETURNING id::text, seq, published_at`, room, a.MembershipID).
		Scan(&v.ID, &v.Seq, &v.PublishedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return errConflict // nothing to publish
	}
	if err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE bb.rooms SET state = 'published' WHERE id = $1 AND state = 'draft'`, room); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "room.publish", "room", room); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, v)
	return nil
}
