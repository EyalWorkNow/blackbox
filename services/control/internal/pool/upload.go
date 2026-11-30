package pool

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/apierr"
	"github.com/EyalWorkNow/blackbox/services/control/internal/storage"
	"github.com/EyalWorkNow/blackbox/services/control/internal/tdfcheck"
)

// Protected uploads (POOL-02 server side). The BLACKBOX Desktop encrypts on
// the client (TDF container profile bbx-tdf3-v1) and the server only ever sees
// CIPHERTEXT: it checks the container's structure and that its key-release
// policy names exactly this tenant and asset (tdfcheck, the same scheme as the
// desktop helper and the KAS gateway), stores it under a tenant-namespaced
// key, and serves it back to callers that pass the online access decision.
// Content scanning is impossible on ciphertext: only structure is checked
// (DATA-03 "opaque" ingestion; the workspace must be in opaque mode).

// UploadConfig enables the protected-upload routes (nil: DEPENDENCY_UNAVAILABLE).
type UploadConfig struct {
	Objects  storage.Objects
	MaxBytes int64    // ciphertext size cap (default 80 MiB, matching the desktop client)
	KASURLs  []string // allowed KAS URLs in a container's key access object
	TTL      time.Duration
}

// DefaultUploadMaxBytes matches the desktop client's download cap.
const DefaultUploadMaxBytes = 80 << 20

const tdfContentType = "application/vnd.blackbox+tdf"

var sha256Re = regexp.MustCompile(`^[0-9a-f]{64}$`)

func (s *Service) uploadCfg() (*UploadConfig, error) {
	if s.Uploads == nil {
		return nil, fail(apierr.DependencyUnavailable)
	}
	return s.Uploads, nil
}

func (u *UploadConfig) max() int64 {
	if u.MaxBytes <= 0 {
		return DefaultUploadMaxBytes
	}
	return u.MaxBytes
}

func objectPath(tenant, key string) string { return "t/" + tenant + "/" + key + ".blackbox" }

// POST /v1/assets/{id}/uploads {size_bytes, sha256, format}: an owner/admin
// reserves the next version of an ACTIVE asset in an opaque-ingestion
// workspace. Returns the one-shot upload URL (same origin), valid TTL.
func (s *Service) startUpload(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	cfg, err := s.uploadCfg()
	if err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var in struct {
		SizeBytes int64  `json:"size_bytes"`
		SHA256    string `json:"sha256"`
		Format    string `json:"format"`
	}
	if err := decode(r, &in); err != nil || in.SizeBytes < 1 || in.SizeBytes > cfg.max() || !sha256Re.MatchString(in.SHA256) || in.Format != "tdf3-zip" {
		return errInvalid
	}
	if _, err := loadAsset(ctx, tx, a, id); err != nil { // pool asset of this tenant, not purged
		return err
	}
	var lifecycle, mode string
	if err := tx.QueryRow(ctx, `SELECT s.lifecycle, w.ingestion_mode FROM bb.assets s
		JOIN bb.workspaces w ON w.tenant_id = s.tenant_id AND w.id = s.workspace_id WHERE s.id = $1 FOR UPDATE OF s`, id).Scan(&lifecycle, &mode); err != nil {
		return err
	}
	if lifecycle != "active" || mode != "opaque" {
		return errConflict // only active assets of opaque-ingestion workspaces accept ciphertext versions
	}
	if err := s.reapUploads(ctx, tx, a, cfg); err != nil {
		return err
	}
	sum, _ := hex.DecodeString(in.SHA256)
	k := make([]byte, 32)
	_, _ = rand.Read(k)
	objectKey := hex.EncodeToString(k)
	var ver string
	var seq int
	if err := tx.QueryRow(ctx, `INSERT INTO bb.asset_versions(tenant_id, asset_id, seq, object_key, sha256, size_bytes, scan_state)
		VALUES ((SELECT bb.current_tenant()), $1, (SELECT coalesce(max(seq), 0) + 1 FROM bb.asset_versions WHERE asset_id = $1), $2, $3, $4, 'opaque_unscanned')
		RETURNING id::text, seq`, id, objectKey, sum, in.SizeBytes).Scan(&ver, &seq); err != nil {
		return err
	}
	ttl := cfg.TTL
	if ttl <= 0 {
		ttl = 15 * time.Minute
	}
	var exp time.Time
	if err := tx.QueryRow(ctx, `INSERT INTO pool.uploads(tenant_id, version_id, asset_id, uploader, expires_at)
		VALUES ((SELECT bb.current_tenant()), $1, $2, $3, now() + make_interval(secs => $4)) RETURNING expires_at`,
		ver, id, a.MembershipID, ttl.Seconds()).Scan(&exp); err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "asset.version_upload_start", "asset_version", ver); err != nil {
		return err
	}
	writeJSON(w, http.StatusCreated, map[string]any{"upload_id": ver, "version_seq": seq, "max_bytes": cfg.max(),
		"expires_at": exp, "upload_url": "/v1/uploads/" + ver})
	return nil
}

// PUT /v1/uploads/{id}: the ciphertext of a reserved version, from the
// membership that reserved it, before expiry, once; recent MFA required.
// Size and SHA-256 must equal the reservation; the container must pass the
// bbx-tdf3-v1 profile check with policy tenant = this tenant, policy asset =
// the reserved asset, and a KAS URL in the allowlist. Then it is stored and the version published (bb.publish_version).
// The request transaction is held while the body is read (bounded by size and
// the server's read timeout).
func (s *Service) putUpload(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	cfg, err := s.uploadCfg()
	if err != nil {
		return err
	}
	ver, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var asset, uploader, scan, objectKey string
	var live, published bool
	var sum []byte
	var size int64
	err = tx.QueryRow(ctx, `SELECT u.asset_id::text, u.uploader::text, u.expires_at > now(), v.published_at IS NOT NULL, v.scan_state,
		v.object_key, v.sha256, v.size_bytes
		FROM pool.uploads u JOIN bb.asset_versions v ON v.tenant_id = u.tenant_id AND v.id = u.version_id
		WHERE u.version_id = $1 FOR UPDATE OF v`, ver).Scan(&asset, &uploader, &live, &published, &scan, &objectKey, &sum, &size)
	if err != nil {
		return err // unknown or foreign upload: NOT_FOUND
	}
	if uploader != a.MembershipID || !live {
		return errNotFound // another admin's reservation, or expired
	}
	if published || scan == "quarantined" {
		return errConflict // single use
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	if ct := r.Header.Get("Content-Type"); ct != tdfContentType || r.ContentLength != size {
		return errInvalid
	}
	f, err := os.CreateTemp("", "bb-upload-*")
	if err != nil {
		return err
	}
	defer func() { f.Close(); os.Remove(f.Name()) }()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r.Body, size+1))
	if err != nil || n != size || !bytesEqual(h.Sum(nil), sum) {
		return errInvalid // truncated, oversized or not the declared ciphertext
	}
	c, err := tdfcheck.ValidateContainer(f, size, cfg.KASURLs)
	// The key-release policy (bound to the key by the policy binding) is
	// authoritative: it must name exactly this tenant and asset. The bbx-meta
	// version id is the client's own (it encrypts before reserving) and only
	// informational, as in the profile.
	if err != nil || c.Tenant != a.TenantID || c.Asset != asset {
		return errInvalid // not a BLACKBOX container bound to this tenant and asset
	}
	if err := audit(ctx, tx, a, "asset.version_upload", "asset_version", ver); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	key := objectPath(a.TenantID, objectKey)
	// From here on a failure (publication refused, COMMIT) must not leave the
	// stored ciphertext behind: deleted best effort; the reaper retries.
	a.fx.onFail = append(a.fx.onFail, func() {
		if err := cfg.Objects.Delete(context.WithoutCancel(ctx), key); err != nil {
			s.Log.Warn("upload: stored object not removed after failure (the reaper retries)", "correlation_id", a.Corr, "err", err)
		}
	})
	if err := cfg.Objects.Put(ctx, key, f, size, tdfContentType); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT bb.publish_version($1)`, ver); err != nil {
		return err
	}
	var seq int
	if err := tx.QueryRow(ctx, `SELECT seq FROM bb.asset_versions WHERE id = $1`, ver).Scan(&seq); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"version_seq": seq, "size_bytes": size, "sha256": hex.EncodeToString(sum), "state": "available"})
	return nil
}

func bytesEqual(a, b []byte) bool {
	if len(a) != len(b) {
		return false
	}
	var d byte
	for i := range a {
		d |= a[i] ^ b[i]
	}
	return d == 0
}

type AssetVersion struct {
	Seq        int        `json:"seq"`
	SizeBytes  int64      `json:"size_bytes"`
	SHA256     string     `json:"sha256"`
	State      string     `json:"state"` // awaiting_upload | available | rejected
	UploadedAt *time.Time `json:"uploaded_at"`
}

// GET /v1/assets/{id}/versions: versions of an asset the caller may see.
func (s *Service) listVersions(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireCatalog(a); err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	if _, err := loadAsset(ctx, tx, a, id); err != nil {
		return err
	}
	rows, err := tx.Query(ctx, `SELECT seq, size_bytes, encode(sha256, 'hex'),
		CASE WHEN published_at IS NOT NULL AND scan_state <> 'quarantined' THEN 'available'
		     WHEN scan_state = 'quarantined' THEN 'rejected' ELSE 'awaiting_upload' END, published_at
		FROM bb.asset_versions WHERE asset_id = $1 ORDER BY seq DESC LIMIT 100`, id)
	if err != nil {
		return err
	}
	items, err := pgx.CollectRows(rows, pgx.RowToStructByPos[AssetVersion])
	if err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
	return nil
}

// GET /v1/assets/{id}/versions/{seq}/content (seq or "latest"): the stored
// ciphertext of a published version. Allowed for owners/admins, and for any
// member or guest that passes the online access decision for "view" on THIS
// asset (Lifecycle.AccessAllowedAsTx: asset grant + revocation ledger +
// anchor). Room grants do not count (POLICY-02). The server never decrypts;
// key release (incl. the device check) happens later at bbkasdecide.
func (s *Service) downloadContent(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	cfg, err := s.uploadCfg()
	if err != nil {
		return err
	}
	id, err := pathID(r, "id")
	if err != nil {
		return err
	}
	seqParam := r.PathValue("seq")
	seq := 0
	if seqParam != "latest" {
		if seq, err = strconv.Atoi(seqParam); err != nil || seq < 1 {
			return errNotFound
		}
	}
	var lifecycle string
	if err := tx.QueryRow(ctx, `SELECT lifecycle FROM bb.assets WHERE id = $1`, id).Scan(&lifecycle); err != nil {
		return err
	}
	if lifecycle != "active" {
		return errNotFound
	}
	if !a.IsAdmin() {
		ok, err := s.Life.AccessAllowedAsTx(ctx, tx, a.TenantID, a.Issuer, a.Subject, id, a.MembershipID, "view")
		if err != nil {
			return err
		}
		if !ok {
			return errNotFound
		}
	}
	var ver, objectKey, sum string
	var size int64
	err = tx.QueryRow(ctx, `SELECT id::text, object_key, encode(sha256, 'hex'), size_bytes, seq FROM bb.asset_versions
		WHERE asset_id = $1 AND published_at IS NOT NULL AND scan_state <> 'quarantined' AND ($2 = 0 OR seq = $2)
		ORDER BY seq DESC LIMIT 1`, id, seq).Scan(&ver, &objectKey, &sum, &size, &seq)
	if err != nil {
		return err
	}
	if err := audit(ctx, tx, a, "asset.download", "asset_version", ver); err != nil {
		return err
	}
	h := w.Header()
	h.Set("Content-Type", tdfContentType)
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	h.Set("Content-Disposition", `attachment; filename="`+id+`-v`+strconv.Itoa(seq)+`.blackbox"`)
	h.Set("X-BB-Version", strconv.Itoa(seq))
	h.Set("X-BB-SHA256", sum)
	w.WriteHeader(http.StatusOK)
	key, tenant := objectPath(a.TenantID, objectKey), a.TenantID
	a.fx.after = func(w http.ResponseWriter) {
		body, n, err := cfg.Objects.Get(context.WithoutCancel(ctx), key)
		if err != nil || n != size {
			s.Log.Error("protected download: object unavailable after authorization", "correlation_id", a.Corr, "tenant", tenant, "err", err)
			panic(http.ErrAbortHandler) // headers are sent: abort so the client sees a broken transfer, never a short file
		}
		defer body.Close()
		if _, err := io.Copy(w, io.LimitReader(body, size)); err != nil && !errors.Is(err, context.Canceled) {
			s.Log.Warn("protected download interrupted", "correlation_id", a.Corr, "err", err)
		}
	}
	return nil
}

// reapUploads ends this tenant's expired, never-completed reservations: their
// version is marked failed (scan_state quarantined: never publishable) and any
// object a failed PUT left behind is deleted (best effort; a failure is
// retried on the next reservation). Bounded per call. It runs at every new
// reservation of the tenant (no cross-tenant sweep: the runtime role only sees
// one tenant at a time).
func (s *Service) reapUploads(ctx context.Context, tx pgx.Tx, a actor, cfg *UploadConfig) error {
	rows, err := tx.Query(ctx, `SELECT v.id::text, v.object_key FROM pool.uploads u
		JOIN bb.asset_versions v ON v.tenant_id = u.tenant_id AND v.id = u.version_id
		WHERE u.expires_at <= now() AND v.published_at IS NULL AND v.scan_state <> 'quarantined'
		ORDER BY u.expires_at LIMIT 50 FOR UPDATE OF v SKIP LOCKED`)
	if err != nil {
		return err
	}
	type stale struct{ ID, Key string }
	olds, err := pgx.CollectRows(rows, pgx.RowToStructByPos[stale])
	if err != nil {
		return err
	}
	for _, o := range olds {
		if err := cfg.Objects.Delete(ctx, objectPath(a.TenantID, o.Key)); err != nil {
			s.Log.Warn("upload reaper: object not removed (retried later)", "correlation_id", a.Corr, "err", err)
			continue
		}
		if _, err := tx.Exec(ctx, `UPDATE bb.asset_versions SET scan_state = 'quarantined' WHERE id = $1 AND published_at IS NULL`, o.ID); err != nil {
			return err
		}
	}
	return nil
}
