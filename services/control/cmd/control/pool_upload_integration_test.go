//go:build integration

// Protected uploads: the server accepts only ciphertext containers (profile
// bbx-tdf3-v1) bound to this tenant, asset and reserved version, stores them in
// real S3-compatible storage (RustFS) under a tenant-namespaced key, and serves
// them back only to callers that pass the online access decision.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
	"github.com/EyalWorkNow/blackbox/services/control/internal/storage"
)

const testKAS = "https://kas.example.test/kas"

// container builds a bbx-tdf3-v1-shaped container (structure only: the payload
// is random bytes standing for ciphertext; no key material).
func container(t *testing.T, tenant, asset, version, kas string, mutate func(m map[string]any)) []byte {
	t.Helper()
	pol, _ := json.Marshal(map[string]any{"uuid": randUUID(), "body": map[string]any{"dataAttributes": []map[string]string{
		{"attribute": "https://blackbox.local/attr/tenant/value/" + tenant},
		{"attribute": "https://blackbox.local/attr/asset/value/" + asset},
		{"attribute": "https://blackbox.local/attr/classification/value/confidential"}}, "dissem": []string{}}})
	meta, _ := json.Marshal(map[string]string{"profile": "bbx-tdf3-v1", "asset_id": asset, "version_id": version})
	m := map[string]any{
		"encryptionInformation": map[string]any{"type": "split", "policy": base64.StdEncoding.EncodeToString(pol),
			"keyAccess": []map[string]string{{"type": "wrapped", "url": kas, "protocol": "kas", "kid": "r1"}}},
		"payload":    map[string]any{"type": "reference", "url": "0.payload", "protocol": "zip", "mimeType": "application/pdf", "isEncrypted": true},
		"assertions": []map[string]any{{"id": "bbx-meta", "statement": map[string]string{"format": "json", "value": string(meta)}}},
	}
	if mutate != nil {
		mutate(m)
	}
	mj, _ := json.Marshal(m)
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	fw, _ := z.Create("0.manifest.json")
	_, _ = fw.Write(mj)
	pw, _ := z.Create("0.payload")
	payload := make([]byte, 4096)
	_, _ = rand.Read(payload)
	_, _ = pw.Write(payload)
	_ = z.Close()
	return buf.Bytes()
}

func (e *e2e) setupUploads(t *testing.T) *s3.Client {
	t.Helper()
	ep, id := os.Getenv("BLACKBOX_TEST_S3_ENDPOINT"), os.Getenv("BLACKBOX_TEST_S3_ACCESS_KEY")
	if ep == "" || id == "" {
		t.Fatal("BLACKBOX_TEST_S3_* not set (integration tests never skip silently)")
	}
	cl := s3.New(s3.Options{Region: "us-east-1", BaseEndpoint: aws.String(ep), UsePathStyle: true,
		Credentials: credentials.NewStaticCredentialsProvider(id, os.Getenv("BLACKBOX_TEST_S3_SECRET_KEY"), "")})
	bucket := "bb-up-" + mustRand(4)
	if _, err := cl.CreateBucket(context.Background(), &s3.CreateBucketInput{Bucket: &bucket}); err != nil {
		t.Fatal(err)
	}
	e.svc.Uploads = &pool.UploadConfig{Objects: storage.Objects{Client: cl, Bucket: bucket}, MaxBytes: 1 << 20, KASURLs: []string{testKAS}, MaxOpen: 100}
	return cl
}

func (e *e2e) opaque(t *testing.T, tenant string) {
	t.Helper()
	ctx := context.Background()
	if err := e.sc.InTenant(ctx, e.owner, tenant, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE bb.workspaces SET ingestion_mode = 'opaque'`)
		return err
	}); err != nil {
		t.Fatal(err)
	}
}

// raw sends a non-JSON request as user (token from the suite's IdP).
func (e *e2e) raw(t *testing.T, user, method, path, ctype string, body []byte) (*http.Response, []byte) {
	t.Helper()
	req, _ := http.NewRequest(method, e.srv.URL+path, bytes.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+e.token(t, user))
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(res.Body)
	res.Body.Close()
	return res, b
}

func TestPoolProtectedUpload(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	cl := e.setupUploads(t)
	acme, ws := e.provision(t, "acme", "acme-admin")
	globex, gws := e.provision(t, "globex", "globex-admin")
	analyst := e.addMember(t, acme, "acme-analyst", "member")
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"}).str("id")
	asset := e.newAsset(t, "acme-admin", ds, "deck.pdf", nil)["id"].(string)
	start := func(user string, ct []byte) resp {
		if user == "acme-admin" {
			user = "acme-admin+desktop" // uploads come from the desktop client
		}
		sum := sha256.Sum256(ct)
		return e.do(t, user, "POST", "/v1/assets/"+asset+"/uploads", map[string]any{"size_bytes": len(ct), "sha256": hex.EncodeToString(sum[:]), "format": "tdf3-zip"})
	}
	probe := container(t, acme, asset, randUUID(), testKAS, nil)

	t.Run("only opaque-ingestion workspaces accept ciphertext versions", func(t *testing.T) {
		e.want(t, start("acme-admin", probe), 409, "CONFLICT")
		e.opaque(t, acme)
		e.want(t, start("acme-analyst", probe), 403, "ACCESS_DENIED")
		e.want(t, start("globex-admin", probe), 404, "NOT_FOUND")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+asset+"/uploads", map[string]any{"size_bytes": 2 << 20, "sha256": strings.Repeat("a", 64), "format": "tdf3-zip"}), 400, "INVALID_REQUEST")
	})

	put := func(user, path string, body []byte) (*http.Response, []byte) {
		if user == "acme-admin" {
			user = "acme-admin+desktop"
		}
		return e.raw(t, user, "PUT", path, "application/vnd.blackbox+tdf", body)
	}
	var ver string
	good := container(t, acme, asset, randUUID(), testKAS, nil)
	t.Run("upload: refused containers leave nothing; the bound container is stored and published", func(t *testing.T) {
		for name, c := range map[string][]byte{
			"other tenant in policy": container(t, globex, asset, randUUID(), testKAS, nil),
			"other asset in policy":  container(t, acme, randUUID(), randUUID(), testKAS, nil),
			"KAS not allowed":        container(t, acme, asset, randUUID(), "https://evil.example/kas", nil),
			"plaintext payload flag": container(t, acme, asset, randUUID(), testKAS, func(m map[string]any) { m["payload"].(map[string]any)["isEncrypted"] = false }),
			"not a zip":              []byte("%PDF-1.7 plaintext"),
		} {
			r := start("acme-admin", c)
			e.want(t, r, 201, "")
			if res, b := put("acme-admin", r.str("upload_url"), c); res.StatusCode != 400 {
				t.Errorf("%s: %d %s", name, res.StatusCode, b)
			}
		}
		// hardening: prepended data (polyglot), a zip comment, a plaintext payload
		polyglot := append([]byte("%PDF-1.7\n"), good...)
		withComment := func() []byte {
			b := append([]byte{}, good...)
			// end-of-central-directory: last 22 bytes; set a 4-byte comment
			b[len(b)-2], b[len(b)-1] = 4, 0
			return append(b, []byte("note")...)
		}()
		plainPDF := func() []byte {
			var buf bytes.Buffer
			z := zip.NewWriter(&buf)
			c := container(t, acme, asset, randUUID(), testKAS, nil)
			zr, _ := zip.NewReader(bytes.NewReader(c), int64(len(c)))
			for _, f := range zr.File {
				w, _ := z.Create(f.Name)
				if f.Name == "0.payload" {
					_, _ = w.Write([]byte("%PDF-1.7\n1 0 obj << /Type /Catalog >> endobj\n"))
					continue
				}
				rc, _ := f.Open()
				_, _ = io.Copy(w, rc)
				rc.Close()
			}
			_ = z.Close()
			return buf.Bytes()
		}()
		for name, c := range map[string][]byte{"polyglot": polyglot, "zip comment": withComment, "plaintext payload": plainPDF} {
			r := start("acme-admin", c)
			e.want(t, r, 201, "")
			if res, b := put("acme-admin", r.str("upload_url"), c); res.StatusCode != 400 {
				t.Errorf("%s: %d %s", name, res.StatusCode, b)
			}
		}
		// only the desktop client may reserve or upload
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+asset+"/uploads", map[string]any{"size_bytes": len(good), "sha256": hex.EncodeToString(func() []byte { x := sha256.Sum256(good); return x[:] }()), "format": "tdf3-zip"}), 403, "ACCESS_DENIED")
		r := start("acme-admin", good)
		e.want(t, r, 201, "")
		ver = r.str("upload_id")
		path := r.str("upload_url")
		if path != "/v1/uploads/"+ver || r.body["max_bytes"].(float64) != 1<<20 {
			t.Fatalf("reservation %s", r.raw)
		}
		if res, _ := put("acme-admin", path, append(append([]byte{}, good...), 0)); res.StatusCode != 400 {
			t.Fatalf("body longer than reserved: %d", res.StatusCode)
		}
		// a rejected body (after an authorized claim: right length, not the declared bytes) is audited
		flipped := append([]byte{}, good...)
		flipped[len(flipped)/2] ^= 0xff
		if res, _ := put("acme-admin", path, flipped); res.StatusCode != 400 {
			t.Fatalf("body with another hash: %d", res.StatusCode)
		}
		bodyAudited := false
		for _, ev := range e.outboxEvents(t, acme) {
			bodyAudited = bodyAudited || (ev["action"] == "asset.version_upload" && ev["reason_code"] == "INVALID_REQUEST")
		}
		if !bodyAudited {
			t.Fatal("rejected upload body not audited")
		}
		if res, _ := put("acme-analyst", path, good); res.StatusCode != 403 {
			t.Fatalf("member PUT: %d", res.StatusCode)
		}
		if res, _ := put("globex-admin", path, good); res.StatusCode != 404 {
			t.Fatalf("foreign PUT: %d", res.StatusCode)
		}
		// another admin of the SAME tenant cannot use this admin's reservation
		e.addMember(t, acme, "outsider", "admin")
		req0, _ := http.NewRequest("PUT", e.srv.URL+path, bytes.NewReader(good))
		req0.Header.Set("Authorization", "Bearer "+e.token(t, "outsider+mfa"))
		req0.Header.Set("Content-Type", "application/vnd.blackbox+tdf")
		res0, err0 := http.DefaultClient.Do(req0)
		if err0 != nil {
			t.Fatal(err0)
		}
		res0.Body.Close()
		if res0.StatusCode != 404 {
			t.Fatalf("other admin's PUT: %d", res0.StatusCode)
		}
		// claim-phase refusals are audited like any other refusal
		denied := false
		for _, ev := range e.outboxEvents(t, acme) {
			denied = denied || (ev["decision"] == "deny" && ev["action"] == "asset.version_upload")
		}
		if !denied {
			t.Fatal("refused PUT (claim phase) not audited")
		}
		if res0.Header.Get("Connection") != "close" && !res0.Close {
			t.Error("refused PUT (body unread) does not close the connection")
		}
		pwd := e.local.mint(t, e.local.key, "acme-admin", map[string]any{"amr": []string{"pwd"}, "azp": "bb-desktop"})
		req, _ := http.NewRequest("PUT", e.srv.URL+path, bytes.NewReader(good))
		req.Header.Set("Authorization", "Bearer "+pwd)
		req.Header.Set("Content-Type", "application/vnd.blackbox+tdf")
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		if res.StatusCode != 401 || !strings.Contains(res.Header.Get("WWW-Authenticate"), "insufficient_user_authentication") {
			t.Fatalf("PUT without MFA: %d %q", res.StatusCode, res.Header.Get("WWW-Authenticate"))
		}
		// a PUT already in flight on this reservation: a second one is refused
		setState := func(st string) {
			if err := e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE pool.uploads SET state = $2, claimed_at = now() WHERE version_id = $1`, ver, st)
				return err
			}); err != nil {
				t.Fatal(err)
			}
		}
		setState("uploading")
		if res, _ := put("acme-admin", path, good); res.StatusCode != 409 {
			t.Fatalf("PUT while another is in flight: %d", res.StatusCode)
		}
		// per-tenant concurrency limit (1 here): another reservation's PUT is refused while one is in flight
		e.svc.Uploads.MaxConcurrent = 1
		other := start("acme-admin", good)
		e.want(t, other, 201, "")
		if res, _ := put("acme-admin", other.str("upload_url"), good); res.StatusCode != 429 {
			t.Fatalf("over the concurrency limit: %d", res.StatusCode)
		}
		// one admin holds at most half of the slots (4 here: 2 per admin)
		e.svc.Uploads.MaxConcurrent = 4
		if res, _ := put("acme-admin", other.str("upload_url"), good); res.StatusCode != 200 {
			t.Fatalf("second slot of this admin: %d", res.StatusCode)
		}
		third := start("acme-admin", good)
		e.want(t, third, 201, "")
		setState2 := func(v, st string) {
			_ = e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
				_, err := tx.Exec(ctx, `UPDATE pool.uploads SET state = $2, claimed_at = now() WHERE version_id = $1`, v, st)
				return err
			})
		}
		setState2(other.str("upload_id"), "uploading") // pretend still in flight (2 of this admin's)
		if res, _ := put("acme-admin", third.str("upload_url"), good); res.StatusCode != 429 {
			t.Fatalf("one admin over half of the slots: %d", res.StatusCode)
		}
		setState2(other.str("upload_id"), "done")
		e.svc.Uploads.MaxConcurrent = 0
		setState("reserved")
		res2, b := put("acme-admin", path, good)
		if res2.StatusCode != 200 {
			t.Fatalf("upload: %d %s", res2.StatusCode, b)
		}
		if res3, _ := put("acme-admin", path, good); res3.StatusCode != 409 {
			t.Fatalf("second PUT: %d", res3.StatusCode)
		}
		// stored under the tenant-namespaced key, byte-identical
		var key string
		_ = e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT object_key FROM bb.asset_versions WHERE id = $1`, ver).Scan(&key)
		})
		obj, err := cl.GetObject(ctx, &s3.GetObjectInput{Bucket: &e.svc.Uploads.Objects.Bucket, Key: aws.String(acme + "/" + key)})
		if err != nil {
			t.Fatal(err)
		}
		stored, _ := io.ReadAll(obj.Body)
		obj.Body.Close()
		if !bytes.Equal(stored, good) {
			t.Fatal("stored object differs from the uploaded ciphertext")
		}
		vs := e.do(t, "acme-admin", "GET", "/v1/assets/"+asset+"/versions", nil)
		ok := false
		for _, v := range vs.items() {
			ok = ok || (v["seq"] == r.body["version_seq"] && v["state"] == "available")
		}
		if !ok {
			t.Fatalf("versions %s", vs.raw)
		}
	})

	t.Run("expired reservation and tombstoned asset", func(t *testing.T) {
		r := start("acme-admin", good)
		e.want(t, r, 201, "")
		if err := e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE pool.uploads SET expires_at = now() - interval '1 second' WHERE version_id = $1`, r.str("upload_id"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		if res, _ := put("acme-admin", r.str("upload_url"), good); res.StatusCode != 404 {
			t.Fatalf("expired reservation: %d", res.StatusCode)
		}
	})

	objectExists := func(tenant, ver string) bool {
		var key string
		if err := e.sc.InTenant(ctx, e.owner, tenant, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT object_key FROM bb.asset_versions WHERE id = $1`, ver).Scan(&key)
		}); err != nil {
			t.Fatal(err)
		}
		_, err := cl.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &e.svc.Uploads.Objects.Bucket, Key: aws.String(tenant + "/" + key)})
		return err == nil
	}
	t.Run("a failure after storing deletes the object; the reaper ends expired reservations", func(t *testing.T) {
		// publication refused after the object was stored (asset tombstoned meanwhile)
		a2 := e.newAsset(t, "acme-admin", ds, "late.pdf", nil)["id"].(string)
		c2 := container(t, acme, a2, randUUID(), testKAS, nil)
		s2 := sha256.Sum256(c2)
		r := e.do(t, "acme-admin+desktop", "POST", "/v1/assets/"+a2+"/uploads", map[string]any{"size_bytes": len(c2), "sha256": hex.EncodeToString(s2[:]), "format": "tdf3-zip"})
		e.want(t, r, 201, "")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+a2+"/tombstone", nil), 200, "")
		if res, b := put("acme-admin", r.str("upload_url"), c2); res.StatusCode != 409 {
			t.Fatalf("PUT to a tombstoned asset: %d %s", res.StatusCode, b)
		}
		if objectExists(acme, r.str("upload_id")) {
			t.Fatal("stored object left behind after the request failed")
		}
		// an orphan of an expired reservation is deleted and the version marked failed at the next reservation
		r3 := start("acme-admin", good)
		e.want(t, r3, 201, "")
		var key string
		_ = e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT object_key FROM bb.asset_versions WHERE id = $1`, r3.str("upload_id")).Scan(&key)
		})
		if _, err := cl.PutObject(ctx, &s3.PutObjectInput{Bucket: &e.svc.Uploads.Objects.Bucket, Key: aws.String(acme + "/" + key),
			Body: bytes.NewReader(good)}); err != nil {
			t.Fatal(err)
		}
		if err := e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, `UPDATE pool.uploads SET expires_at = now() - interval '1 second' WHERE version_id = $1`, r3.str("upload_id"))
			return err
		}); err != nil {
			t.Fatal(err)
		}
		e.want(t, start("acme-admin", good), 201, "") // triggers the reaper for this tenant
		if objectExists(acme, r3.str("upload_id")) {
			t.Fatal("reaper left the orphan object")
		}
		var scan, state string
		_ = e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
			return tx.QueryRow(ctx, `SELECT v.scan_state, u.state FROM bb.asset_versions v JOIN pool.uploads u ON u.version_id = v.id WHERE v.id = $1`,
				r3.str("upload_id")).Scan(&scan, &state)
		})
		if scan != "quarantined" || state != "failed" {
			t.Fatalf("reaped reservation: scan_state %q, state %q", scan, state)
		}
		vs := e.do(t, "acme-admin", "GET", "/v1/assets/"+asset+"/versions", nil)
		for _, v := range vs.items() {
			if v["seq"].(float64) == r3.body["version_seq"].(float64) {
				t.Fatalf("failed reservation still listed: %s", vs.raw)
			}
		}
	})

	t.Run("open reservations are capped per admin and asset", func(t *testing.T) {
		a4 := e.newAsset(t, "acme-admin", ds, "cap.pdf", nil)["id"].(string)
		c4 := container(t, acme, a4, randUUID(), testKAS, nil)
		s4 := sha256.Sum256(c4)
		e.svc.Uploads.MaxOpen = 2
		defer func() { e.svc.Uploads.MaxOpen = 100 }()
		for i, want := range []int{201, 201, 409} {
			r := e.do(t, "acme-admin+desktop", "POST", "/v1/assets/"+a4+"/uploads", map[string]any{"size_bytes": len(c4), "sha256": hex.EncodeToString(s4[:]), "format": "tdf3-zip"})
			if r.status != want {
				t.Fatalf("reservation %d: %d", i, r.status)
			}
		}
	})

	t.Run("download: admins, and members/guests with a view grant on THIS asset only", func(t *testing.T) {
		get := func(user string, hdr ...string) (*http.Response, []byte) {
			req, _ := http.NewRequest("GET", e.srv.URL+"/v1/assets/"+asset+"/versions/latest/content", nil)
			req.Header.Set("Authorization", "Bearer "+e.token(t, user))
			for i := 0; i+1 < len(hdr); i += 2 {
				req.Header.Set(hdr[i], hdr[i+1])
			}
			res, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(res.Body)
			res.Body.Close()
			return res, b
		}
		if res, b := get("acme-admin"); res.StatusCode != 200 || !bytes.Equal(b, good) || res.Header.Get("Content-Type") != "application/vnd.blackbox+tdf" {
			t.Fatalf("admin download: %d %d bytes", res.StatusCode, len(b))
		}
		if res, _ := get("acme-analyst"); res.StatusCode != 404 {
			t.Fatalf("member without grant: %d", res.StatusCode)
		}
		if res, _ := get("globex-admin"); res.StatusCode != 404 {
			t.Fatalf("other tenant: %d", res.StatusCode)
		}
		g := e.do(t, "acme-admin", "POST", "/v1/assets/"+asset+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"metadata", "view"},
			"expires_at": time.Now().Add(time.Hour).UTC().Format(time.RFC3339)})
		e.want(t, g, 201, "")
		if res, b := get("acme-analyst"); res.StatusCode != 200 || !bytes.Equal(b, good) {
			t.Fatalf("member with grant: %d", res.StatusCode)
		}
		// members see metadata-only assets too, marked not openable (same decision as the download)
		meta := e.newAsset(t, "acme-admin", ds, "meta-only.pdf", nil)["id"].(string)
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+meta+"/grants", map[string]any{"membership_id": analyst, "actions": []string{"metadata"}}), 201, "")
		canOpen := map[string]any{}
		for _, it := range e.do(t, "acme-analyst", "GET", "/v1/assets", nil).items() {
			canOpen[it["id"].(string)] = it["can_open"]
		}
		if canOpen[asset] != true || canOpen[meta] != false {
			t.Fatalf("member can_open: %v", canOpen)
		}
		// an external investor (guest) with a document-specific grant
		room := e.do(t, "acme-admin", "POST", "/v1/rooms", map[string]any{"workspace_id": ws, "name": "r", "template": "empty", "nda_required": false}).str("id")
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/rooms/"+room+"/publish", nil), 200, "")
		inv := e.do(t, "acme-admin", "POST", "/v1/rooms/"+room+"/invitations", map[string]any{"email": testUsers["investor-one"], "expires_in_hours": 1})
		e.want(t, e.do(t, "investor-one", "POST", "/v1/invitations/redeem", map[string]any{"token": inv.str("token"), "accept_nda": true}), 200, "")
		guest := membershipIn(t, e, "investor-one", acme)
		if res, _ := get("investor-one"); res.StatusCode != 404 {
			t.Fatalf("guest with a room grant only: %d (room grants are browse/metadata only)", res.StatusCode)
		}
		// the guest catalog lists exactly what the guest can open (visibility == openability)
		listed := func() []string {
			r := e.do(t, "investor-one", "GET", "/v1/assets", nil)
			e.want(t, r, 200, "")
			var ids []string
			for _, it := range r.items() {
				ids = append(ids, it["id"].(string))
			}
			return ids
		}
		if ids := listed(); len(ids) != 0 {
			t.Fatalf("guest lists assets it cannot open: %v", ids)
		}
		e.want(t, e.do(t, "investor-one", "GET", "/v1/assets?q=deck", nil), 400, "INVALID_REQUEST")
		gg := e.do(t, "acme-admin", "POST", "/v1/assets/"+asset+"/grants", map[string]any{"membership_id": guest, "actions": []string{"view"}})
		e.want(t, gg, 201, "")
		if res, b := get("investor-one"); res.StatusCode != 200 || !bytes.Equal(b, good) {
			t.Fatalf("guest with an asset grant: %d", res.StatusCode)
		}
		if ids := listed(); len(ids) != 1 || ids[0] != asset {
			t.Fatalf("guest catalog with a view grant: %v", ids)
		}
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/grants/"+gg.str("id")+"/revoke", nil), 200, "")
		if res, _ := get("investor-one"); res.StatusCode != 404 {
			t.Fatalf("guest after revocation: %d", res.StatusCode)
		}
		if ids := listed(); len(ids) != 0 {
			t.Fatalf("guest catalog after revocation: %v", ids)
		}
		// a DBA rewinds the revocation in the main database: the ledger still says revoked,
		// so the catalog (same online decision as the download) does not list it
		su, _ := url.Parse(os.Getenv("BLACKBOX_TEST_PG_OWNER_DSN"))
		su.Path = "/" + e.dbName
		dba, err := pgx.Connect(ctx, su.String())
		if err != nil {
			t.Fatal(err)
		}
		for _, q := range []string{`ALTER TABLE bb.grants DISABLE TRIGGER USER`, `UPDATE bb.grants SET revoked_at = NULL WHERE id = '` + gg.str("id") + `'`,
			`ALTER TABLE bb.grants ENABLE TRIGGER USER`} {
			if _, err := dba.Exec(ctx, q); err != nil {
				t.Fatal(err)
			}
		}
		dba.Close(ctx)
		if ids := listed(); len(ids) != 0 {
			t.Fatalf("guest catalog follows a rewound DB row: %v", ids)
		}
		if res, _ := get("investor-one"); res.StatusCode != 404 {
			t.Fatalf("download after a rewound revocation: %d", res.StatusCode)
		}
		e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+asset+"/tombstone", nil), 200, "")
		if res, _ := get("acme-analyst"); res.StatusCode != 404 {
			t.Fatalf("tombstoned asset: %d", res.StatusCode)
		}
		e.want(t, start("acme-admin", good), 409, "CONFLICT") // no new versions on a tombstoned asset
	})
	_ = gws
}

// Purge (DATA-04) deletes the uploaded ciphertext: the stored key is exactly
// bb.purge_target's (tenant_id/object_key).
func TestPoolUploadPurgeDeletesCiphertext(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	cl := e.setupUploads(t)
	tenant, ws := e.provisionNoWait(t, "acme-admin")
	e.opaque(t, tenant)
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"}).str("id")
	asset := e.newAsset(t, "acme-admin", ds, "gone.pdf", nil)["id"].(string)
	c := container(t, tenant, asset, randUUID(), testKAS, nil)
	sum := sha256.Sum256(c)
	r := e.do(t, "acme-admin+desktop", "POST", "/v1/assets/"+asset+"/uploads", map[string]any{"size_bytes": len(c), "sha256": hex.EncodeToString(sum[:]), "format": "tdf3-zip"})
	e.want(t, r, 201, "")
	if res, b := e.raw(t, "acme-admin+desktop", "PUT", r.str("upload_url"), "application/vnd.blackbox+tdf", c); res.StatusCode != 200 {
		t.Fatalf("upload %d %s", res.StatusCode, b)
	}
	var key string
	_ = e.sc.InTenant(ctx, e.owner, tenant, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT object_key FROM bb.asset_versions WHERE id = $1`, r.str("upload_id")).Scan(&key)
	})
	objKey := tenant + "/" + key
	if _, err := cl.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &e.svc.Uploads.Objects.Bucket, Key: &objKey}); err != nil {
		t.Fatalf("uploaded object not at the purge key: %v", err)
	}
	e.want(t, e.do(t, "acme-admin", "POST", "/v1/assets/"+asset+"/tombstone", nil), 200, "")
	p := e.do(t, "acme-admin+mfa", "POST", "/v1/assets/"+asset+"/purge", nil)
	if p.status != 200 || p.str("lifecycle") != "purging" {
		t.Fatalf("purge %d %s", p.status, p.raw)
	}
	// the storage worker step (DATA-04): delete every version of bb.purge_target's key
	if _, err := e.svc.Life.DeleteObject(ctx, tenant, r.str("upload_id"), storage.S3{Client: cl, Bucket: e.svc.Uploads.Objects.Bucket}); err != nil {
		t.Fatal(err)
	}
	vs, err := cl.ListObjectVersions(ctx, &s3.ListObjectVersionsInput{Bucket: &e.svc.Uploads.Objects.Bucket, Prefix: &objKey})
	if err != nil {
		t.Fatal(err)
	}
	if len(vs.Versions)+len(vs.DeleteMarkers) != 0 {
		t.Fatalf("ciphertext still stored after purge: %d versions", len(vs.Versions))
	}
	if r2 := e.do(t, "acme-admin", "GET", "/v1/assets/"+asset, nil); r2.status != 404 {
		t.Fatalf("purged asset still visible: %d", r2.status)
	}
}

// The role, client and step-up are re-checked at publish time: an admin removed
// while the body is in transit publishes nothing.
func TestPoolUploadRecheckAtPublish(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	cl := e.setupUploads(t)
	acme, ws := e.provision(t, "acme", "acme-admin")
	second := e.addMember(t, acme, "investor-one", "admin")
	e.opaque(t, acme)
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"}).str("id")
	asset := e.newAsset(t, "acme-admin", ds, "x.pdf", nil)["id"].(string)
	c := container(t, acme, asset, randUUID(), testKAS, nil)
	sum := sha256.Sum256(c)
	r := e.do(t, "investor-one+desktop", "POST", "/v1/assets/"+asset+"/uploads", map[string]any{"size_bytes": len(c), "sha256": hex.EncodeToString(sum[:]), "format": "tdf3-zip"})
	e.want(t, r, 201, "")
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(c[:100])
		// mid-transfer: the owner removes this admin
		if rr := e.do(t, "acme-admin+mfa", "POST", "/v1/members/"+second+"/remove", nil); rr.status != 200 {
			t.Errorf("remove: %d %s", rr.status, rr.raw)
		}
		_, _ = pw.Write(c[100:])
		_ = pw.Close()
	}()
	req, _ := http.NewRequest("PUT", e.srv.URL+r.str("upload_url"), pr)
	req.ContentLength = int64(len(c))
	req.Header.Set("Authorization", "Bearer "+e.token(t, "investor-one+desktop"))
	req.Header.Set("Content-Type", "application/vnd.blackbox+tdf")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 403 && res.StatusCode != 404 {
		t.Fatalf("PUT by an admin removed mid-transfer: %d", res.StatusCode)
	}
	var published bool
	var key string
	_ = e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
		return tx.QueryRow(ctx, `SELECT published_at IS NOT NULL, object_key FROM bb.asset_versions WHERE id = $1`, r.str("upload_id")).Scan(&published, &key)
	})
	k := acme + "/" + key
	if _, err := cl.HeadObject(ctx, &s3.HeadObjectInput{Bucket: &e.svc.Uploads.Objects.Bucket, Key: &k}); published || err == nil {
		t.Fatalf("published=%v, object stored=%v", published, err == nil)
	}
}

// Step-up freshness is judged again at publish time: a transfer that outlasts
// the step-up window publishes nothing.
func TestPoolUploadStepUpExpiresDuringTransfer(t *testing.T) {
	e := setupE2E(t)
	e.setupUploads(t)
	acme, ws := e.provision(t, "acme", "acme-admin")
	e.opaque(t, acme)
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"}).str("id")
	asset := e.newAsset(t, "acme-admin", ds, "x.pdf", nil)["id"].(string)
	c := container(t, acme, asset, randUUID(), testKAS, nil)
	sum := sha256.Sum256(c)
	old := e.svc.ActionStepUp
	e.svc.ActionStepUp = auth.StepUp{AMR: []string{"otp"}, MaxAge: 3 * time.Second}
	defer func() { e.svc.ActionStepUp = old }()
	tok := e.token(t, "acme-admin+desktop") // auth_time now
	r := e.do(t, "raw:"+tok, "POST", "/v1/assets/"+asset+"/uploads", map[string]any{"size_bytes": len(c), "sha256": hex.EncodeToString(sum[:]), "format": "tdf3-zip"})
	e.want(t, r, 201, "")
	pr, pw := io.Pipe()
	go func() {
		_, _ = pw.Write(c[:100])
		time.Sleep(4 * time.Second) // the step-up window ends mid-transfer
		_, _ = pw.Write(c[100:])
		_ = pw.Close()
	}()
	req, _ := http.NewRequest("PUT", e.srv.URL+r.str("upload_url"), pr)
	req.ContentLength = int64(len(c))
	req.Header.Set("Authorization", "Bearer "+tok)
	req.Header.Set("Content-Type", "application/vnd.blackbox+tdf")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	res.Body.Close()
	if res.StatusCode != 401 {
		t.Fatalf("PUT whose step-up expired during the transfer: %d", res.StatusCode)
	}
}

// An owner switches a workspace to opaque ingestion through the API (no
// database edit), so the Desktop can upload ciphertext versions.
func TestPoolIngestionModeAPI(t *testing.T) {
	e := setupE2E(t)
	ctx := context.Background()
	e.setupUploads(t)
	acme, ws := e.provision(t, "acme", "acme-admin") // owner
	_, gws := e.provision(t, "globex", "globex-admin")
	e.addMember(t, acme, "outsider", "admin")
	e.addMember(t, acme, "acme-analyst", "member")
	ds := e.do(t, "acme-admin", "POST", "/v1/datasets", map[string]any{"workspace_id": ws, "name": "d"}).str("id")
	asset := e.newAsset(t, "acme-admin", ds, "x.pdf", nil)["id"].(string)
	c := container(t, acme, asset, randUUID(), testKAS, nil)
	sum := sha256.Sum256(c)
	reserve := func() resp {
		return e.do(t, "acme-admin+desktop", "POST", "/v1/assets/"+asset+"/uploads", map[string]any{"size_bytes": len(c), "sha256": hex.EncodeToString(sum[:]), "format": "tdf3-zip"})
	}
	path := "/v1/workspaces/" + ws + "/ingestion-mode"
	opaque := map[string]any{"mode": "opaque"}
	e.want(t, reserve(), 409, "CONFLICT")                                             // a fresh workspace is "scanned"
	e.want(t, e.do(t, "outsider+mfa", "PUT", path, opaque), 403, "ACCESS_DENIED")     // admin, not owner
	e.want(t, e.do(t, "acme-analyst+mfa", "PUT", path, opaque), 403, "ACCESS_DENIED") // member
	pwd := e.local.mint(t, e.local.key, "acme-admin", map[string]any{"amr": []string{"pwd"}})
	if r := e.do(t, "raw:"+pwd, "PUT", path, opaque); r.status != 401 {
		t.Fatalf("owner without recent MFA: %d", r.status)
	}
	e.want(t, e.do(t, "globex-admin+mfa", "PUT", path, opaque), 404, "NOT_FOUND")                                  // another tenant's workspace
	e.want(t, e.do(t, "acme-admin+mfa", "PUT", "/v1/workspaces/"+gws+"/ingestion-mode", opaque), 404, "NOT_FOUND") // ditto, from acme
	e.want(t, e.do(t, "acme-admin+mfa", "PUT", path, map[string]any{"mode": "plaintext"}), 400, "INVALID_REQUEST")
	r := e.do(t, "acme-admin+mfa", "PUT", path, opaque)
	if r.status != 200 || r.str("ingestion_mode") != "opaque" || r.str("previous") != "scanned" || r.str("result") != "changed" {
		t.Fatalf("owner enables opaque: %d %s", r.status, r.raw)
	}
	// a no-op is answered, not recorded as a change
	if r := e.do(t, "acme-admin+mfa", "PUT", path, opaque); r.status != 200 || r.str("result") != "unchanged" {
		t.Fatalf("no-op: %d %s", r.status, r.raw)
	}
	if l := e.do(t, "acme-admin", "GET", "/v1/workspaces", nil); l.items()[0]["ingestion_mode"] != "opaque" {
		t.Fatalf("workspaces %s", l.raw)
	}
	res := reserve()
	e.want(t, res, 201, "")
	// back to scanned: refused while a ciphertext upload is in flight
	_ = e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE pool.uploads SET state = 'uploading', claimed_at = now() WHERE version_id = $1`, res.str("upload_id"))
		return err
	})
	e.want(t, e.do(t, "acme-admin+mfa", "PUT", path, map[string]any{"mode": "scanned"}), 409, "CONFLICT")
	// a crashed claim (older than the transfer window, as for the upload limit) does not block the switch
	_ = e.sc.InTenant(ctx, e.owner, acme, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE pool.uploads SET claimed_at = now() - interval '16 minutes' WHERE version_id = $1`, res.str("upload_id"))
		return err
	})
	e.want(t, e.do(t, "acme-admin+mfa", "PUT", path, map[string]any{"mode": "scanned"}), 200, "")
	e.want(t, reserve(), 409, "CONFLICT")
	var changes []string
	for _, ev := range e.outboxEvents(t, acme) {
		if ev["action"] == "workspace.ingestion_mode" && ev["decision"] == "allow" {
			d, _ := ev["details"].(map[string]any)
			changes = append(changes, fmt.Sprint(d["ingestion_mode_from"], "->", d["ingestion_mode_to"]))
		}
	}
	if !slices.Equal(changes, []string{"scanned->opaque", "opaque->scanned"}) {
		t.Fatalf("workspace.ingestion_mode events %v, want exactly the two changes with from/to", changes)
	}
	// the runtime role still cannot write the column directly (DATA-03 guard)
	err := e.sc.InTenant(ctx, e.app, acme, func(tx pgx.Tx) error {
		_, err := tx.Exec(ctx, `UPDATE bb.workspaces SET ingestion_mode = 'opaque' WHERE id = $1`, ws)
		return err
	})
	if err == nil || !strings.Contains(err.Error(), "42501") {
		t.Fatalf("app role wrote ingestion_mode directly: %v", err)
	}
}
