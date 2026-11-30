package pool

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/apierr"
	"github.com/EyalWorkNow/blackbox/services/control/internal/storage"
	"github.com/EyalWorkNow/blackbox/services/control/internal/tdfcheck"
)

// Protected uploads (POOL-02 server side). The BLACKBOX Desktop encrypts on the
// client (TDF container profile bbx-tdf3-v1) and uploads the container. The
// server cannot prove that the payload is encrypted: it checks the container's
// STRUCTURE (zip from offset 0, no comment, the profile check of tdfcheck =
// the desktop helper's and the KAS gateway's scheme, a key-release policy
// naming exactly this tenant and asset, an allowed KAS) and refuses payloads
// that look like well-known plaintext formats (best effort). Only the desktop
// client may upload (azp allowlist). A malicious authorized client could still
// upload unencrypted bytes: that is its own data. Content scanning is
// impossible on ciphertext (DATA-03 "opaque" ingestion; the workspace must be
// in opaque mode).

// UploadConfig enables the protected-upload routes (nil: DEPENDENCY_UNAVAILABLE).
type UploadConfig struct {
	Objects       storage.Objects
	MaxBytes      int64    // ciphertext size cap (default 80 MiB, matching the desktop client)
	KASURLs       []string // allowed KAS URLs in a container's key access object
	Clients       []string // token azp allowed to reserve/upload (default bb-desktop)
	TTL           time.Duration
	TempDir       string        // where bodies are spooled (default os.TempDir())
	MaxConcurrent int           // uploads in progress per tenant (default 4)
	Transfer      time.Duration // read/write deadline for one transfer (default 15 min)
	MaxOpen       int           // open reservations per admin and asset (default 3)
	MaxDownloads  [2]int        // concurrent downloads: all tenants, one tenant (default 16, 4)

	mu        sync.Mutex
	downloads map[string]int // in progress per tenant ("" = all)
}

// acquireDownload bounds concurrent downloads (each spools up to MaxBytes to
// disk) per process and per tenant; the release func is idempotent.
func (u *UploadConfig) acquireDownload(tenant string) (func(), bool) {
	all, one := u.MaxDownloads[0], u.MaxDownloads[1]
	if all <= 0 {
		all = 16
	}
	if one <= 0 {
		one = 4
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.downloads == nil {
		u.downloads = map[string]int{}
	}
	if u.downloads[""] >= all || u.downloads[tenant] >= one {
		return nil, false
	}
	u.downloads[""]++
	u.downloads[tenant]++
	var once sync.Once
	return func() {
		once.Do(func() {
			u.mu.Lock()
			u.downloads[""]--
			u.downloads[tenant]--
			u.mu.Unlock()
		})
	}, true
}

// ExtendTransferDeadlines sets the connection's read AND write deadlines for
// the whole of one large transfer (the server's own timeouts are short); an
// error means the writer cannot reach the connection.
func ExtendTransferDeadlines(w http.ResponseWriter, d time.Duration) error {
	rc, until := http.NewResponseController(w), time.Now().Add(d)
	return errors.Join(rc.SetReadDeadline(until), rc.SetWriteDeadline(until))
}

// PrepareTempDir returns the spool directory. Configured
// (BLACKBOX_UPLOAD_TMP_DIR): it must exist, be a directory with mode 0700, and
// the spool files a previous run left in it are removed (one directory per
// control process). Not configured: a fresh private 0700 directory under the
// OS temp dir (never swept: it is new).
func PrepareTempDir(dir string) (string, error) {
	if dir == "" {
		return os.MkdirTemp("", "bb-control-spool-")
	}
	fi, err := os.Stat(dir)
	if err != nil {
		return "", fmt.Errorf("BLACKBOX_UPLOAD_TMP_DIR: %w", err)
	}
	// Windows has no POSIX mode bits (Go reports 0777 for every directory; access is ACL-based), so the 0700
	// check applies outside Windows only — the same rule as config.CheckFileSafety. The control service is
	// deployed on Linux; an ACL check for a Windows deployment is not implemented.
	if !fi.IsDir() || runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
		return "", errors.New("BLACKBOX_UPLOAD_TMP_DIR must be a directory with mode 0700")
	}
	for _, pat := range []string{"bb-upload-*", "bb-download-*"} {
		old, _ := filepath.Glob(filepath.Join(dir, pat))
		for _, f := range old {
			_ = os.Remove(f)
		}
	}
	return dir, nil
}

// DefaultUploadMaxBytes matches the desktop client's download cap.
const DefaultUploadMaxBytes = 80 << 20

const (
	tdfContentType       = "application/vnd.blackbox+tdf"
	maxOpenReservations  = 3 // per admin and asset
	defaultMaxConcurrent = 4
	maxManifest          = 96 << 10 // policy (≤ 64 KiB base64) + key access + integrity
)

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

func (u *UploadConfig) transfer() time.Duration {
	if u.Transfer <= 0 {
		return 15 * time.Minute
	}
	return u.Transfer
}

func (u *UploadConfig) clientAllowed(azp string) bool {
	if len(u.Clients) == 0 {
		return azp == "bb-desktop"
	}
	return slices.Contains(u.Clients, azp)
}

// objectPath is the S3 key of a version's object: exactly what bb.purge_target
// returns (tenant_id || '/' || object_key), so the DATA-04 purge deletes it.
func objectPath(tenant, key string) string { return tenant + "/" + key }

// POST /v1/assets/{id}/uploads {size_bytes, sha256, format}: an owner/admin,
// using the desktop client, reserves the next version of an ACTIVE asset in an
// opaque-ingestion workspace (at most 3 open reservations per admin and asset).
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
	if !cfg.clientAllowed(a.AZP) {
		return errDenied // uploads come from the desktop client only
	}
	if err := requireStepUp(a); err != nil {
		return err // asked at reservation, so the PUT (body not read on refusal) rarely meets it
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
	var open int
	if err := tx.QueryRow(ctx, `SELECT count(*)::int FROM pool.uploads WHERE asset_id = $1 AND uploader = $2
		AND state IN ('reserved', 'uploading') AND expires_at > now()`, id, a.MembershipID).Scan(&open); err != nil {
		return err
	}
	maxOpen := cfg.MaxOpen
	if maxOpen <= 0 {
		maxOpen = maxOpenReservations
	}
	if open >= maxOpen {
		return errConflict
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

// ---- PUT /v1/uploads/{id}: three phases ------------------------------------
//  1. claim (short transaction): same membership as the reservation, desktop
//     client, recent MFA, not expired, state reserved -> uploading (a second
//     PUT is refused), per-tenant concurrency limit;
//  2. spool (NO transaction): the body is read to a temp file under a
//     per-transfer read deadline, hashed and compared with the reservation;
//  3. the request transaction (putUpload): structure checks, store, publish,
//     state done. If it fails, the claim is released (reserved again) unless
//     the transaction in fact committed.

type uploadPhase struct {
	s       *Service
	cfg     *UploadConfig
	ver     string
	size    int64
	sum     []byte
	file    *os.File
	claimed bool
}

type spoolKey struct{}

func (s *Service) preBody(pattern string) func() bodyPhase {
	if pattern != "PUT /v1/uploads/{id}" {
		return nil
	}
	return func() bodyPhase { return &uploadPhase{s: s} }
}

type bodyPhase interface {
	claim(ctx context.Context, tx pgx.Tx, a actor, r *http.Request) error
	spool(w http.ResponseWriter, r *http.Request) (*http.Request, func(), error)
	release(ctx context.Context, tenant string)
}

func (u *uploadPhase) claim(ctx context.Context, tx pgx.Tx, a actor, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	cfg, err := u.s.uploadCfg()
	if err != nil {
		return err
	}
	ver, err := pathID(r, "id")
	if err != nil {
		return err
	}
	var uploader, state, scan string
	var live, published bool
	err = tx.QueryRow(ctx, `SELECT u.uploader::text, u.expires_at > now(), u.state, v.published_at IS NOT NULL, v.scan_state, v.sha256, v.size_bytes
		FROM pool.uploads u JOIN bb.asset_versions v ON v.tenant_id = u.tenant_id AND v.id = u.version_id
		WHERE u.version_id = $1 FOR UPDATE OF u`, ver).Scan(&uploader, &live, &state, &published, &scan, &u.sum, &u.size)
	if err != nil {
		return err // unknown or foreign upload: NOT_FOUND
	}
	if uploader != a.MembershipID || !live {
		return errNotFound // another admin's reservation, or expired
	}
	if !cfg.clientAllowed(a.AZP) {
		return errDenied
	}
	if state != "reserved" || published || scan == "quarantined" {
		return errConflict // in progress, done or failed: single use
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	if ct := r.Header.Get("Content-Type"); ct != tdfContentType || r.ContentLength != u.size {
		return errInvalid
	}
	limit := cfg.MaxConcurrent
	if limit <= 0 {
		limit = defaultMaxConcurrent
	}
	// Serialized per tenant (advisory transaction lock), so two claims cannot
	// both see a free slot; one admin may hold at most half of the slots.
	if _, err := tx.Exec(ctx, `SELECT pg_advisory_xact_lock(727291, hashtext(bb.current_tenant()::text))`); err != nil {
		return err
	}
	var busy, mine int
	if err := tx.QueryRow(ctx, `SELECT count(*)::int, count(*) FILTER (WHERE uploader = $2)::int FROM pool.uploads
		WHERE state = 'uploading' AND claimed_at > now() - make_interval(secs => $1)`,
		cfg.transfer().Seconds(), a.MembershipID).Scan(&busy, &mine); err != nil {
		return err
	}
	if busy >= limit || mine >= max(1, limit/2) {
		return fail(apierr.QuotaExceeded)
	}
	if _, err := tx.Exec(ctx, `UPDATE pool.uploads SET state = 'uploading', claimed_at = now() WHERE version_id = $1`, ver); err != nil {
		return err
	}
	u.cfg, u.ver, u.claimed = cfg, ver, true
	return nil
}

func (u *uploadPhase) spool(w http.ResponseWriter, r *http.Request) (*http.Request, func(), error) {
	if err := ExtendTransferDeadlines(w, u.cfg.transfer()); err != nil {
		return nil, nil, err // the server's 30 s Read/WriteTimeout would cut the transfer: refuse instead
	}
	f, err := os.CreateTemp(u.cfg.TempDir, "bb-upload-*")
	if err != nil {
		return nil, nil, err
	}
	cleanup := func() { f.Close(); os.Remove(f.Name()) }
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, h), io.LimitReader(r.Body, u.size+1))
	if err != nil || n != u.size || !bytes.Equal(h.Sum(nil), u.sum) {
		cleanup()
		return nil, nil, errInvalid // truncated, oversized or not the declared ciphertext
	}
	u.file = f
	return r.WithContext(context.WithValue(r.Context(), spoolKey{}, f)), cleanup, nil
}

// release returns an unfinished claim to 'reserved' (retry possible) unless
// the upload completed (state done: the request transaction committed).
func (u *uploadPhase) release(ctx context.Context, tenant string) {
	if !u.claimed {
		return
	}
	u.claimed = false
	err := u.s.Scoper.InTenant(ctx, u.s.DB, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE pool.uploads SET state = 'reserved', claimed_at = NULL WHERE version_id = $1 AND state = 'uploading'`, u.ver)
		return err
	})
	if err != nil {
		u.s.Log.Warn("upload: claim not released (it lapses with the reservation)", "version", u.ver, "err", err)
	}
}

// putUpload is phase 3, in the request transaction.
func (s *Service) putUpload(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	cfg, err := s.uploadCfg()
	if err != nil {
		return err
	}
	f, _ := r.Context().Value(spoolKey{}).(*os.File)
	ver, err := pathID(r, "id")
	if err != nil || f == nil {
		return errInvalid
	}
	// Re-checked at publish time (the claim may be minutes old): the CURRENT
	// role, the desktop client and a step-up that is still fresh.
	if err := requireAdmin(a); err != nil {
		return err
	}
	if !cfg.clientAllowed(a.AZP) {
		return errDenied
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	var asset, uploader, state, objectKey string
	var sum []byte
	var size int64
	if err := tx.QueryRow(ctx, `SELECT u.asset_id::text, u.uploader::text, u.state, v.object_key, v.sha256, v.size_bytes
		FROM pool.uploads u JOIN bb.asset_versions v ON v.tenant_id = u.tenant_id AND v.id = u.version_id
		WHERE u.version_id = $1 FOR UPDATE OF u`, ver).Scan(&asset, &uploader, &state, &objectKey, &sum, &size); err != nil {
		return err
	}
	if uploader != a.MembershipID || state != "uploading" {
		return errConflict
	}
	if err := checkCiphertext(f, size); err != nil {
		return errInvalid
	}
	c, err := tdfcheck.ValidateContainer(f, size, cfg.KASURLs)
	// The key-release policy must name exactly this tenant and asset: KAS and
	// bbkasdecide release keys by these attributes. The bbx-meta version id is
	// the client's own (it encrypts before reserving), informational only.
	if err != nil || c.Tenant != a.TenantID || c.Asset != asset {
		return errInvalid
	}
	if err := audit(ctx, tx, a, "asset.version_upload", "asset_version", ver); err != nil {
		return err
	}
	var xid string
	if err := tx.QueryRow(ctx, `SELECT pg_current_xact_id()::text`).Scan(&xid); err != nil {
		return err
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return err
	}
	key := objectPath(a.TenantID, objectKey)
	// From here on a failure must not leave the stored object behind, unless
	// the transaction did commit (a lost COMMIT acknowledgement): checked with
	// pg_xact_status before deleting (as DATA-06 settles lost commits).
	a.fx.onFail = append(a.fx.onFail, func() {
		bg := context.WithoutCancel(ctx)
		var st *string
		if err := s.DB.QueryRow(bg, `SELECT pg_xact_status($1::xid8)`, xid).Scan(&st); err != nil || (st != nil && *st != "aborted") {
			s.Log.Warn("upload: outcome uncertain or committed: stored object kept", "correlation_id", a.Corr, "err", err)
			return
		}
		if err := cfg.Objects.Delete(bg, key); err != nil {
			s.Log.Warn("upload: stored object not removed after failure (the reaper retries)", "correlation_id", a.Corr, "err", err)
		}
	})
	if err := cfg.Objects.Put(ctx, key, f, size, tdfContentType); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `SELECT bb.publish_version($1)`, ver); err != nil {
		return err
	}
	if _, err := tx.Exec(ctx, `UPDATE pool.uploads SET state = 'done' WHERE version_id = $1`, ver); err != nil {
		return err
	}
	var seq int
	if err := tx.QueryRow(ctx, `SELECT seq FROM bb.asset_versions WHERE id = $1`, ver).Scan(&seq); err != nil {
		return err
	}
	writeJSON(w, http.StatusOK, map[string]any{"version_seq": seq, "size_bytes": size, "sha256": hex.EncodeToString(sum), "state": "available"})
	return nil
}

// plaintextMagic: well-known plaintext formats a payload must not start with.
var plaintextMagic = [][]byte{[]byte("%PDF"), []byte("PK\x03\x04"), []byte("\x89PNG"), []byte("\xff\xd8\xff"), []byte("GIF8"),
	[]byte("{\\rtf"), []byte("\xd0\xcf\x11\xe0"), []byte("<?xml"), []byte("<!DOCTYPE"), []byte("<html")}

// checkCiphertext: the container starts at offset 0 with a zip local header
// (no prepended data: no polyglot), has no zip comment, a manifest of at most
// 96 KiB, and a payload that does not START like plaintext (known magic
// numbers, or mostly printable ASCII). Best effort, does NOT prove
// encryption: magic at an offset, UTF-16 text, compressed or otherwise
// encoded plaintext pass.
func checkCiphertext(f *os.File, size int64) error {
	head := make([]byte, 4)
	if _, err := f.ReadAt(head, 0); err != nil || !bytes.Equal(head, []byte("PK\x03\x04")) {
		return errors.New("not a zip from offset 0")
	}
	zr, err := zip.NewReader(f, size)
	if err != nil || zr.Comment != "" {
		return errors.New("zip comment or unreadable")
	}
	for _, e := range zr.File {
		// a real manifest is a few KiB: no room for a plaintext copy in unknown fields
		if e.Name == "0.manifest.json" && e.UncompressedSize64 > maxManifest {
			return errors.New("manifest too large")
		}
	}
	for _, e := range zr.File {
		if e.Name != "0.payload" {
			continue
		}
		rc, err := e.Open()
		if err != nil {
			return err
		}
		b, _ := io.ReadAll(io.LimitReader(rc, 4096))
		rc.Close()
		for _, m := range plaintextMagic {
			if bytes.HasPrefix(b, m) {
				return errors.New("payload looks like plaintext")
			}
		}
		if len(b) >= 64 {
			printable := 0
			for _, c := range b {
				if c == '\n' || c == '\r' || c == '\t' || (c >= 0x20 && c < 0x7f) {
					printable++
				}
			}
			if printable*10 >= len(b)*9 {
				return errors.New("payload looks like text")
			}
		}
	}
	return nil
}

type AssetVersion struct {
	Seq        int        `json:"seq"`
	SizeBytes  int64      `json:"size_bytes"`
	SHA256     string     `json:"sha256"`
	State      string     `json:"state"` // awaiting_upload | available | rejected
	UploadedAt *time.Time `json:"uploaded_at"`
}

// GET /v1/assets/{id}/versions: versions of an asset the caller may see
// (failed reservations are not listed).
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
		FROM bb.asset_versions WHERE asset_id = $1 AND NOT (published_at IS NULL AND scan_state = 'quarantined')
		ORDER BY seq DESC LIMIT 100`, id)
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
// container of a published version. Allowed for owners/admins, and for any
// member or guest that passes the online access decision for "view" on THIS
// asset (Lifecycle.AccessAllowedAsTx: asset grant + revocation ledger +
// anchor). Room grants do not count (POLICY-02). The server never decrypts;
// key release (incl. the device check) happens later at bbkasdecide. The
// object's SHA-256 is verified before any byte is sent and announced in
// X-BB-SHA256 (the client verifies it too).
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
	release, ok := cfg.acquireDownload(a.TenantID)
	if !ok {
		return fail(apierr.QuotaExceeded)
	}
	a.fx.onFail = append(a.fx.onFail, release)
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
		defer release()
		if err := ExtendTransferDeadlines(w, cfg.transfer()); err != nil {
			s.Log.Error("protected download: write deadline not supported", "correlation_id", a.Corr, "err", err)
			panic(http.ErrAbortHandler)
		}
		bg := context.WithoutCancel(ctx)
		body, n, err := cfg.Objects.Get(bg, key)
		if err != nil || n != size {
			s.Log.Error("protected download: object unavailable after authorization", "correlation_id", a.Corr, "tenant", tenant, "err", err)
			panic(http.ErrAbortHandler) // headers are sent: abort so the client sees a broken transfer, never a short file
		}
		defer body.Close()
		f, err := os.CreateTemp(cfg.TempDir, "bb-download-*")
		if err != nil {
			panic(http.ErrAbortHandler)
		}
		defer func() { f.Close(); os.Remove(f.Name()) }()
		hh := sha256.New()
		if _, err := io.Copy(io.MultiWriter(f, hh), io.LimitReader(body, size)); err != nil || hex.EncodeToString(hh.Sum(nil)) != sum {
			s.Log.Error("protected download: stored object does not match its recorded SHA-256", "correlation_id", a.Corr, "tenant", tenant, "err", err)
			panic(http.ErrAbortHandler)
		}
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			panic(http.ErrAbortHandler)
		}
		if _, err := io.Copy(w, f); err != nil && !errors.Is(err, context.Canceled) {
			s.Log.Warn("protected download interrupted", "correlation_id", a.Corr, "err", err)
		}
	}
	return nil
}

// reapUploads ends this tenant's expired, never-completed reservations: any
// object a failed PUT left behind is deleted (best effort; retried at the next
// reservation) and the reservation and its version are marked failed
// (scan_state quarantined: never publishable). Bounded per call; runs at every
// new reservation of the tenant (the runtime role sees one tenant at a time).
func (s *Service) reapUploads(ctx context.Context, tx pgx.Tx, a actor, cfg *UploadConfig) error {
	rows, err := tx.Query(ctx, `SELECT v.id::text, v.object_key FROM pool.uploads u
		JOIN bb.asset_versions v ON v.tenant_id = u.tenant_id AND v.id = u.version_id
		WHERE u.expires_at <= now() AND u.state IN ('reserved', 'uploading') AND v.published_at IS NULL AND v.scan_state <> 'quarantined'
		ORDER BY u.expires_at LIMIT 50 FOR UPDATE OF u, v SKIP LOCKED`)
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
		if _, err := tx.Exec(ctx, `UPDATE pool.uploads SET state = 'failed' WHERE version_id = $1`, o.ID); err != nil {
			return err
		}
	}
	return nil
}
