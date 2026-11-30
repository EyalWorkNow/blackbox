//go:build poolhelper

// Driven by services/control/cmd/control TestPoolDesktopHelperAgainstControl
// (it starts a REAL control API over TLS with PostgreSQL, the ledger, RustFS
// and DPoP required, provisions the tenant and asset, mints the user's
// DPoP-bound token and runs this test with BB_IT_* set). It exercises the
// helper's real upload() and download() code (reserve, PUT, step-up handling,
// DPoP proofs, upload-URL pinning, download bound) against that server.
// Only the TDF encryption is replaced: without an OpenTDF platform/KAS the
// writer emits a structurally valid bbx-tdf3-v1 container (random payload,
// real profile attributes), which the server checks exactly like a real one.
package main

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"testing"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"golang.org/x/oauth2"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
)

func env(t *testing.T, k string) string {
	v := os.Getenv(k)
	if v == "" {
		t.Fatalf("%s not set: run TestPoolDesktopHelperAgainstControl in services/control", k)
	}
	return v
}

func TestHelperAgainstControl(t *testing.T) {
	base, tenant, asset, kas := env(t, "BB_IT_CONTROL"), env(t, "BB_IT_TENANT"), env(t, "BB_IT_ASSET"), env(t, "BB_IT_KAS")
	caPEM, err := os.ReadFile(env(t, "BB_IT_CA"))
	if err != nil {
		t.Fatal(err)
	}
	keyJSON, err := os.ReadFile(env(t, "BB_IT_KEY"))
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.ParseKey(keyJSON)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(caPEM)
	old := http.DefaultTransport
	http.DefaultTransport = &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}
	defer func() { http.DefaultTransport = old }()

	var sent []byte
	oldW := newTDFWriter
	newTDFWriter = func(cfg, jwk.Key, *oauth2.Token) (tdfWriter, func(), error) {
		return func(_ context.Context, w io.Writer, r io.Reader, _ int64, tn, as, class, versionID string) error {
			if _, err := io.ReadAll(r); err != nil { // the plaintext is consumed, never written
				return err
			}
			pol, _ := json.Marshal(map[string]any{"uuid": versionID, "body": map[string]any{"dataAttributes": []map[string]string{
				{"attribute": profile.TenantFQN(tn)}, {"attribute": profile.AssetFQN(as)}, {"attribute": profile.ClassificationFQN(class)}}, "dissem": []string{}}})
			meta, _ := json.Marshal(profile.Meta{Profile: profile.ProfileName, AssetID: as, VersionID: versionID})
			m, _ := json.Marshal(map[string]any{
				"encryptionInformation": map[string]any{"type": "split", "policy": base64.StdEncoding.EncodeToString(pol),
					"keyAccess": []map[string]string{{"type": "wrapped", "url": kas, "protocol": "kas", "kid": "r1"}}},
				"payload":    map[string]any{"type": "reference", "url": "0.payload", "protocol": "zip", "mimeType": "application/pdf", "isEncrypted": true},
				"assertions": []map[string]any{{"id": profile.MetaAssertionID, "statement": map[string]string{"format": "json", "value": string(meta)}}},
			})
			var buf bytes.Buffer
			z := zip.NewWriter(&buf)
			fw, _ := z.Create("0.manifest.json")
			_, _ = fw.Write(m)
			pw, _ := z.Create("0.payload")
			p := make([]byte, 2048)
			_, _ = rand.Read(p)
			_, _ = pw.Write(p)
			if err := z.Close(); err != nil {
				return err
			}
			sent = buf.Bytes()
			_, err := w.Write(sent)
			return err
		}, func() {}, nil
	}
	defer func() { newTDFWriter = oldW }()

	u := &userSession{c: cfg{}, key: key, tok: &oauth2.Token{AccessToken: env(t, "BB_IT_TOKEN")}, reused: true}
	pdf := filepath.Join(t.TempDir(), "deck.pdf")
	if err := os.WriteFile(pdf, []byte("%PDF-1.4\n% plaintext marker\n%%EOF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	res, code := upload(context.Background(), u, base, tenant, asset, pdf)
	if code != "" || res.Result != "uploaded" || res.VersionSeq < 1 {
		t.Fatalf("upload against the real control API: %+v code=%q", res, code)
	}
	got, code := download(context.Background(), u.client(base), tenant, asset)
	if code != "" || !bytes.Equal(got, sent) {
		t.Fatalf("download: code=%q equal=%v", code, bytes.Equal(got, sent))
	}
	if bytes.Contains(got, []byte("plaintext marker")) {
		t.Fatal("plaintext reached the server")
	}
	// another asset id: the server refuses (the policy names this asset only)
	if _, code := download(context.Background(), u.client(base), tenant, "00000000-0000-4000-8000-000000000000"); code == "" {
		t.Fatal("download of an unknown asset succeeded")
	}
	t.Logf("helper upload -> version %d, download %d bytes, byte-identical", res.VersionSeq, len(got))
}
