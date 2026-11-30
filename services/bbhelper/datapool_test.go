package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"golang.org/x/oauth2"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/errs"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/idp"
)

const (
	tA     = "a1a1a1a1-0000-4000-8000-00000000000a"
	tB     = "b2b2b2b2-0000-4000-8000-00000000000b"
	assetA = "c3c3c3c3-0000-4000-8000-00000000000c"
	upID   = "e5e5e5e5-0000-4000-8000-00000000000e"
	marker = "BBUPLOADPLAINMARKER-71c0"
)

// mockAPI is a stand-in for the control API endpoints the Data Pool agent builds
// (shapes only; tests). It verifies the DPoP proof of every request.
type mockAPI struct {
	t         *testing.T
	srv       *httptest.Server
	key       jwk.Key
	mu        sync.Mutex
	posted    map[string]any
	put       []byte
	putCT     string
	stepUp    int  // number of PUTs answered with a step-up challenge
	evilURL   bool // reserve answers an upload_url on another origin
	proofErr  []string
	digest    string        // download: "" correct X-BB-SHA256, "none" absent, else this value
	broken    bool          // GET /v1/assets fails (500) for the tenant c0c0…
	stepUpRs  int           // reserve answers with a step-up challenge this many times
	hangUp    int           // PUTs whose connection is closed without an answer
	lostAck   bool          // the first PUT is stored but its answer lost; later PUTs get 409
	listSHA   string        // GET versions: the sha256 listed for seq 3 ("" = the stored PUT's)
	stall     bool          // download: send part of the body, then stop sending
	trickle   bool          // download: send the body slowly but steadily
	stallHead bool          // with stall: send only the headers, then stop
	pages     int           // GET /v1/assets for tA: this many pages of 100, linked by next_cursor
	guestMore bool          // GET /v1/assets for tB (guest): signals more with a next_cursor
	slowHead  time.Duration // PUT and download: the server works this long before answering
	calls     []string
}

func newMockAPI(t *testing.T, key jwk.Key) *mockAPI {
	m := &mockAPI{t: t, key: key}
	m.srv = httptest.NewTLSServer(http.HandlerFunc(m.serve))
	t.Cleanup(m.srv.Close)
	return m
}

func (m *mockAPI) serve(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.calls = append(m.calls, r.Method+" "+r.URL.Path)
	scheme, tok, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	jkt, _ := dpop.Thumbprint(m.key)
	if scheme != "DPoP" || tok == "" {
		m.proofErr = append(m.proofErr, r.URL.Path+": no DPoP authorization")
		w.WriteHeader(401)
		return
	}
	if _, err := dpop.Verify(r.Header.Get("DPoP"), r.Method, m.srv.URL+r.URL.Path, tok, jkt, "", time.Minute, dpop.NewReplay()); err != nil {
		m.proofErr = append(m.proofErr, r.URL.Path+": "+err.Error())
		w.WriteHeader(401)
		return
	}
	switch {
	case m.slowHead > 0 && (r.Method == "PUT" || strings.HasSuffix(r.URL.Path, "/content")) && !m.stall:
		d := m.slowHead
		if r.Method == "PUT" {
			m.put, _ = io.ReadAll(r.Body) // whole body received, then the server works
		}
		m.mu.Unlock()
		time.Sleep(d)
		m.mu.Lock()
		if r.Method == "PUT" {
			w.WriteHeader(201)
			return
		}
		body := []byte("PK-container-bytes")
		sum := sha256.Sum256(body)
		w.Header().Set("X-BB-SHA256", hex.EncodeToString(sum[:]))
		_, _ = w.Write(body)
	case r.Method == "GET" && r.URL.Path == "/v1/me":
		_ = json.NewEncoder(w).Encode(map[string]any{"memberships": []map[string]string{
			{"tenant_id": tA, "tenant_slug": "acme", "membership_id": upID, "role": "admin"},
			{"tenant_id": tB, "tenant_slug": "other", "membership_id": upID, "role": "guest"},
			{"tenant_id": "c0c0c0c0-0000-4000-8000-000000000000", "tenant_slug": "x", "membership_id": upID, "role": "superuser"},
			{"tenant_id": "c1c1c1c1-0000-4000-8000-000000000000", "tenant_slug": "flaky", "membership_id": upID, "role": "member"},
		}})
	case r.Method == "GET" && r.URL.Path == "/v1/assets":
		if r.Header.Get("X-BB-Tenant") == "c1c1c1c1-0000-4000-8000-000000000000" {
			if m.broken {
				w.WriteHeader(500)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"total": 0, "items": []any{}})
			return
		}
		if r.Header.Get("X-BB-Tenant") == tA && m.pages > 0 {
			if r.URL.Query().Get("limit") != "100" {
				w.WriteHeader(400)
				return
			}
			p := 0
			if c := r.URL.Query().Get("cursor"); c != "" {
				if _, err := fmt.Sscanf(c, "pg:%d", &p); err != nil || p < 1 || p >= m.pages {
					w.WriteHeader(400)
					return
				}
			}
			items := []map[string]string{}
			for i := 0; i < 100; i++ {
				items = append(items, map[string]string{"id": fmt.Sprintf("a0a0a0a0-0000-4000-8000-%012d", p*100+i), "name": "doc", "classification": "internal", "lifecycle": "active"})
			}
			out := map[string]any{"total": m.pages * 100, "items": items}
			if p+1 < m.pages {
				out["next_cursor"] = fmt.Sprintf("pg:%d", p+1)
			}
			_ = json.NewEncoder(w).Encode(out)
			return
		}
		if r.Header.Get("X-BB-Tenant") == tB && r.URL.Query().Get("cursor") != "" {
			w.WriteHeader(400) // guests/auditors: cursors are refused
			return
		}
		if r.Header.Get("X-BB-Tenant") == tB && m.guestMore {
			_ = json.NewEncoder(w).Encode(map[string]any{"total": 1, "next_cursor": "more", "items": []map[string]any{
				{"id": "f6f6f6f6-0000-4000-8000-00000000000f", "name": "Shared memo", "classification": "internal", "lifecycle": "active"}}})
			return
		}
		if r.Header.Get("X-BB-Tenant") == tB { // a guest: one shared document
			_ = json.NewEncoder(w).Encode(map[string]any{"total": 1, "items": []map[string]any{
				{"id": "f6f6f6f6-0000-4000-8000-00000000000f", "name": "Shared memo", "classification": "internal", "lifecycle": "active", "can_open": false}}})
			return
		}
		if r.Header.Get("X-BB-Tenant") != tA {
			w.WriteHeader(404)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"total": 3, "items": []map[string]string{
			{"id": assetA, "name": "Board deck Q4", "classification": "confidential", "lifecycle": "active"},
			{"id": "d4d4d4d4-0000-4000-8000-00000000000d", "name": "old", "classification": "internal", "lifecycle": "tombstoned"},
			{"id": "not-a-uuid", "name": "x", "classification": "internal", "lifecycle": "active"},
		}})
	case r.Method == "GET" && r.URL.Path == "/v1/assets/"+assetA:
		_ = json.NewEncoder(w).Encode(map[string]string{"id": assetA, "name": "Board deck Q4", "classification": "confidential", "lifecycle": "active"})
	case r.Method == "POST" && r.URL.Path == "/v1/assets/"+assetA+"/uploads" && m.stepUpRs > 0:
		m.stepUpRs--
		w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", acr_values="mfa", max_age=300`)
		w.WriteHeader(401)
	case r.Method == "PUT" && r.URL.Path == "/v1/uploads/"+upID && m.lostAck:
		if m.put != nil {
			w.WriteHeader(409)
			return
		}
		m.put, _ = io.ReadAll(r.Body)
		if hj, ok := w.(http.Hijacker); ok {
			c, _, _ := hj.Hijack()
			_ = c.Close()
		}
	case r.Method == "GET" && r.URL.Path == "/v1/assets/"+assetA+"/versions":
		sum := sha256.Sum256(m.put)
		sha := hex.EncodeToString(sum[:])
		if m.listSHA != "" {
			sha = m.listSHA
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"items": []map[string]any{
			{"seq": 3, "size_bytes": len(m.put), "sha256": sha, "state": "available", "uploaded_at": "2026-11-30T00:00:00Z"}}})
	case r.Method == "PUT" && r.URL.Path == "/v1/uploads/"+upID && m.hangUp > 0:
		m.hangUp--
		if hj, ok := w.(http.Hijacker); ok {
			c, _, _ := hj.Hijack()
			_ = c.Close()
		}
	case r.Method == "POST" && r.URL.Path == "/v1/assets/"+assetA+"/uploads":
		_ = json.NewDecoder(r.Body).Decode(&m.posted)
		u := m.srv.URL + "/v1/uploads/" + upID
		if m.evilURL {
			u = "https://evil.example/v1/uploads/" + upID
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"upload_id": upID, "version_seq": 3, "max_bytes": 1 << 20, "expires_at": "2026-12-01T00:00:00Z", "upload_url": u})
	case r.Method == "PUT" && r.URL.Path == "/v1/uploads/"+upID:
		if m.stepUp > 0 {
			m.stepUp--
			w.Header().Set("WWW-Authenticate", `Bearer error="insufficient_user_authentication", acr_values="mfa", max_age=300`)
			w.WriteHeader(401)
			return
		}
		m.put, _ = io.ReadAll(r.Body)
		m.putCT = r.Header.Get("Content-Type")
		w.WriteHeader(201)
	case r.Method == "GET" && r.URL.Path == "/v1/assets/"+assetA+"/versions/latest/content" && m.stall:
		w.Header().Set("Content-Length", "100")
		w.Header().Set("X-BB-SHA256", strings.Repeat("0", 64)) // the body read is reached
		if !m.stallHead {
			_, _ = w.Write([]byte("PK"))
		}
		w.(http.Flusher).Flush()
		m.mu.Unlock()
		<-r.Context().Done()
		m.mu.Lock()
	case r.Method == "GET" && r.URL.Path == "/v1/assets/"+assetA+"/versions/latest/content" && m.trickle:
		body := []byte("PK-container-bytes")
		sum := sha256.Sum256(body)
		w.Header().Set("X-BB-SHA256", hex.EncodeToString(sum[:]))
		m.mu.Unlock()
		for _, b := range body { // ~1.8 s in all, 100 ms between bytes
			_, _ = w.Write([]byte{b})
			w.(http.Flusher).Flush()
			time.Sleep(100 * time.Millisecond)
		}
		m.mu.Lock()
	case r.Method == "GET" && r.URL.Path == "/v1/assets/"+assetA+"/versions/latest/content":
		body := []byte("PK-container-bytes")
		sum := sha256.Sum256(body)
		switch m.digest {
		case "":
			w.Header().Set("X-BB-SHA256", hex.EncodeToString(sum[:]))
		case "none":
		default:
			w.Header().Set("X-BB-SHA256", m.digest)
		}
		_, _ = w.Write(body)
	case r.URL.Path == "/redirect":
		http.Redirect(w, r, "https://evil.example/steal", http.StatusTemporaryRedirect)
	default:
		w.WriteHeader(404)
	}
}

// fakeTDF "encrypts" by reversing the bytes: enough to prove what reaches the server.
func fakeTDF(t *testing.T) {
	old := newTDFWriter
	newTDFWriter = func(cfg, jwk.Key, *oauth2.Token) (tdfWriter, func(), error) {
		return func(_ context.Context, w io.Writer, r io.Reader, _ int64, tenant, asset, class, _ string) error {
			b, err := io.ReadAll(r)
			if err != nil {
				return err
			}
			for i, j := 0, len(b)-1; i < j; i, j = i+1, j-1 {
				b[i], b[j] = b[j], b[i]
			}
			_, err = w.Write(append([]byte("TDF:"+tenant+":"+asset+":"+class+":"), b...))
			return err
		}, func() {}, nil
	}
	t.Cleanup(func() { newTDFWriter = old })
}

func testSession(t *testing.T, m *mockAPI) *userSession {
	return &userSession{c: cfg{}, key: m.key, tok: &oauth2.Token{AccessToken: "user-at"}, reused: true}
}

func pdfFile(t *testing.T) string {
	p := filepath.Join(t.TempDir(), "doc.pdf")
	if err := os.WriteFile(p, []byte("%PDF-1.4\n% "+marker+"\n%%EOF\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestCatalogListsViewableActiveAssetsPerRole(t *testing.T) {
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	u := testSession(t, m)
	a := u.client(m.srv.URL)
	a.hc = m.srv.Client()
	ts, code := catalog(context.Background(), a)
	if code != "" || len(ts) != 3 || ts[0].TenantID != tA || len(ts[0].Assets) != 1 || ts[0].Assets[0].ID != assetA {
		t.Fatalf("catalog: %+v code=%s", ts, code)
	}
	// A guest sees the documents shared with it (to open); an unknown role is dropped.
	if ts[1].TenantID != tB || ts[1].Role != "guest" || len(ts[1].Assets) != 1 {
		t.Fatalf("guest tenant: %+v", ts[1])
	}
	// The server's can_open passes through; absent stays absent (not "false").
	if c := ts[1].Assets[0].CanOpen; c == nil || *c || ts[0].Assets[0].CanOpen != nil {
		t.Fatalf("can_open: %+v %+v", ts[1].Assets[0], ts[0].Assets[0])
	}
	if len(m.proofErr) != 0 {
		t.Fatalf("proofs: %v", m.proofErr)
	}
}

func TestUploadSendsOnlyCiphertextWithDPoP(t *testing.T) {
	fakeTDF(t)
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	u := testSession(t, m)
	tmp := t.TempDir()
	t.Setenv("TMPDIR", tmp)
	res, code := uploadWith(t, m, u, pdfFile(t))
	if code != "" || res.Result != "uploaded" || res.VersionSeq != 3 {
		t.Fatalf("upload: %+v %s calls=%v proofs=%v", res, code, m.calls, m.proofErr)
	}
	if bytes.Contains(m.put, []byte(marker)) {
		t.Fatal("plaintext reached the server")
	}
	if !bytes.HasPrefix(m.put, []byte("TDF:"+tA+":"+assetA+":confidential:")) {
		t.Fatalf("not the encrypted container with the server's classification: %q", m.put[:40])
	}
	sum := sha256.Sum256(m.put)
	if m.posted["sha256"] != hex.EncodeToString(sum[:]) || m.posted["size_bytes"] != float64(len(m.put)) || m.posted["format"] != "tdf3-zip" {
		t.Fatalf("reserve body %v", m.posted)
	}
	if m.putCT != TDFContentType {
		t.Fatalf("content type %q", m.putCT)
	}
	if len(m.proofErr) != 0 {
		t.Fatalf("every call must carry a valid DPoP proof for its method+URL: %v", m.proofErr)
	}
	// Nothing was written to the temp directory (no plaintext or ciphertext spill).
	if ents, _ := os.ReadDir(tmp); len(ents) != 0 {
		t.Fatalf("files written to TMPDIR: %v", ents)
	}
}

func uploadWith(t *testing.T, m *mockAPI, u *userSession, file string) (dpResult, string) {
	t.Helper()
	old := http.DefaultTransport
	http.DefaultTransport = m.srv.Client().Transport // the mock's self-signed CA
	defer func() { http.DefaultTransport = old }()
	return upload(context.Background(), u, m.srv.URL, tA, assetA, file)
}

func TestUploadRefusesForeignUploadURLAndNonPDF(t *testing.T) {
	fakeTDF(t)
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	m.evilURL = true
	if _, code := uploadWith(t, m, testSession(t, m), pdfFile(t)); code != errs.DependencyUnavailable || m.put != nil {
		t.Fatalf("foreign upload_url: code=%s put=%d", code, len(m.put))
	}
	m.evilURL = false
	np := filepath.Join(t.TempDir(), "x.pdf")
	_ = os.WriteFile(np, []byte("MZ not a pdf"), 0o600)
	if _, code := uploadWith(t, m, testSession(t, m), np); code != errs.UnsupportedFormat {
		t.Fatalf("non-PDF: %s", code)
	}
	if _, ok := checkUploadURL("https://api.test", uploadSlot{UploadID: upID, UploadURL: "https://api.test/v1/uploads/" + upID + "/../x"}); ok {
		t.Fatal("path trick accepted")
	}
}

func TestUploadStepUpLogsInAgainWithTheSameKey(t *testing.T) {
	fakeTDF(t)
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	m.stepUp = 1
	var got []string
	old := pkceLogin
	pkceLogin = func(_ context.Context, _, _, _ string, k jwk.Key, agent idp.Agent, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
		a, _ := dpop.Thumbprint(k)
		b, _ := dpop.Thumbprint(key)
		if a != b {
			t.Error("step-up must keep the device key")
		}
		cfg := oauth2.Config{Endpoint: oauth2.Endpoint{AuthURL: "https://idp.test/auth"}}
		got = append(got, cfg.AuthCodeURL("s", opts...))
		return &oauth2.Token{AccessToken: "stepped-up"}, nil
	}
	defer func() { pkceLogin = old }()
	res, code := uploadWith(t, m, testSession(t, m), pdfFile(t))
	if code != "" || res.Result != "uploaded" || len(got) != 1 {
		t.Fatalf("step-up: %+v %s logins=%d", res, code, len(got))
	}
	for _, p := range []string{"prompt=login", "max_age=0", "acr_values=mfa"} {
		if !strings.Contains(got[0], p) {
			t.Errorf("step-up login URL lacks %s: %s", p, got[0])
		}
	}
	// A second refusal after the step-up is not retried forever.
	m.stepUp = 5
	m.put = nil
	if _, code := uploadWith(t, m, testSession(t, m), pdfFile(t)); code != errs.AuthRequired || m.put != nil {
		t.Fatalf("repeated step-up: %s", code)
	}
}

func TestDownloadIsBoundedAndDPoP(t *testing.T) {
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	a := testSession(t, m).client(m.srv.URL)
	a.hc = m.srv.Client()
	b, code := download(context.Background(), a, tA, assetA)
	if code != "" || string(b) != "PK-container-bytes" || len(m.proofErr) != 0 {
		t.Fatalf("download: %q %s %v", b, code, m.proofErr)
	}
}

func TestDownloadVerifiesTheStatedDigest(t *testing.T) {
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	a := testSession(t, m).client(m.srv.URL)
	a.hc.Transport = m.srv.Client().Transport
	for _, c := range []struct{ digest, want string }{{"none", errs.DependencyUnavailable}, {strings.Repeat("0", 64), errs.InvalidRequest}} {
		m.digest = c.digest
		if b, code := download(context.Background(), a, tA, assetA); code != c.want || b != nil {
			t.Errorf("digest %q: code=%s", c.digest, code)
		}
	}
}

func TestClientDoesNotFollowRedirects(t *testing.T) {
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	a := testSession(t, m).client(m.srv.URL)
	a.hc.Transport = m.srv.Client().Transport
	var v map[string]any
	if code := a.getJSON(context.Background(), "/redirect", tA, &v); code != errs.DependencyUnavailable {
		t.Fatalf("redirect followed or misreported: %s", code)
	}
}

func TestCACheck(t *testing.T) {
	dir := t.TempDir()
	mk := func(isCA bool) []byte {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bb dev CA"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
			IsCA: isCA, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	write := func(name string, b []byte) string {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, b, 0o600)
		return p
	}
	never := func(*x509.Certificate) bool { return false }
	ca := mk(true)
	if r := checkCA(write("ca.pem", ca), never); !r.OK || len(r.SHA256) != 64 || !strings.Contains(r.Subject, "bb dev CA") {
		t.Fatalf("private CA refused: %+v", r)
	}
	for name, b := range map[string][]byte{"bundle.pem": append(append([]byte{}, ca...), mk(true)...), "leaf.pem": mk(false), "junk.pem": []byte("not pem")} {
		if r := checkCA(write(name, b), never); r.OK {
			t.Errorf("%s accepted", name)
		}
	}
	if r := checkCA(write("public.pem", ca), func(*x509.Certificate) bool { return true }); r.OK {
		t.Error("a system-trusted root was accepted")
	}
}

func TestCatalogIsolatesOneCompanysFailure(t *testing.T) {
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	m.broken = true
	a := testSession(t, m).client(m.srv.URL)
	a.hc.Transport = m.srv.Client().Transport
	ts, code := catalog(context.Background(), a)
	if code != "" || len(ts) != 3 {
		t.Fatalf("one failing company aborted the catalog: %+v %s", ts, code)
	}
	if ts[0].Notice != "" || len(ts[0].Assets) != 1 || ts[2].Notice != errs.DependencyUnavailable || len(ts[2].Assets) != 0 {
		t.Fatalf("notices: %+v", ts)
	}
}

func stubStepUp(t *testing.T, logins *int) {
	old := pkceLogin
	pkceLogin = func(_ context.Context, _, _, _ string, _ jwk.Key, _ idp.Agent, _ ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
		*logins++
		return &oauth2.Token{AccessToken: "stepped-up"}, nil
	}
	t.Cleanup(func() { pkceLogin = old })
}

func TestStepUpAtReserveAndPutHangUp(t *testing.T) {
	fakeTDF(t)
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	logins := 0
	stubStepUp(t, &logins)
	m.stepUpRs = 1
	if res, code := uploadWith(t, m, testSession(t, m), pdfFile(t)); code != "" || res.Result != "uploaded" || logins != 1 {
		t.Fatalf("step-up at reserve: %+v %s logins=%d", res, code, logins)
	}
	// The server closes the connection on the PUT (e.g. it answered 401 mid-body): retried once.
	m.put, m.hangUp = nil, 1
	if res, code := uploadWith(t, m, testSession(t, m), pdfFile(t)); code != "" || res.Result != "uploaded" || m.put == nil {
		t.Fatalf("PUT after a hang-up: %+v %s", res, code)
	}
	m.put, m.hangUp = nil, 5
	if _, code := uploadWith(t, m, testSession(t, m), pdfFile(t)); code == "" || m.put != nil {
		t.Fatalf("persistent hang-up must fail: %s", code)
	}
}

// A PUT whose answer was lost but which the server stored: the retry gets 409, the helper
// finds its own digest in the version list and reports success, without uploading again.
func TestPutRetryConflictConfirmsFromTheVersionList(t *testing.T) {
	fakeTDF(t)
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	m.lostAck = true
	res, code := uploadWith(t, m, testSession(t, m), pdfFile(t))
	if code != "" || res.Result != "uploaded" || res.VersionSeq != 3 {
		t.Fatalf("lost answer, stored version: %+v %s", res, code)
	}
	reserves := 0
	for _, c := range m.calls {
		if c == "POST /v1/assets/"+assetA+"/uploads" {
			reserves++
		}
	}
	if reserves != 1 {
		t.Fatalf("must never re-reserve/re-upload automatically: %v", m.calls)
	}
	// The listed version is not ours (another digest): reported clearly, not as success.
	m2 := newMockAPI(t, key)
	m2.lostAck, m2.listSHA = true, strings.Repeat("ab", 32)
	if res, code := uploadWith(t, m2, testSession(t, m2), pdfFile(t)); code != "UPLOAD_UNCONFIRMED" || res.Result == "uploaded" {
		t.Fatalf("foreign digest must be UPLOAD_UNCONFIRMED: %+v %s", res, code)
	}
}

// A transfer that stops making progress is aborted by the idle timeout although the overall
// window is far away.
func TestTransferAbortsWhenIdle(t *testing.T) {
	ctx, done := transferCtx(context.Background(), time.Hour, 200*time.Millisecond)
	defer done()
	touch := ctx.Value(progressKey{}).(func(bool))
	for i := 0; i < 5; i++ { // progress keeps it alive past the idle span
		time.Sleep(100 * time.Millisecond)
		touch(true)
	}
	if ctx.Err() != nil {
		t.Fatal("a progressing transfer must not be aborted")
	}
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("an idle transfer must be aborted")
	}
	// Integration: a download that stalls mid-body fails as a transport error.
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	m.stall = true
	old := transferIdleFor
	transferIdleFor = func() time.Duration { return 300 * time.Millisecond }
	t.Cleanup(func() { transferIdleFor = old })
	a := testSession(t, m).client(m.srv.URL)
	a.hc = m.srv.Client()
	a.hc.Timeout = time.Hour // only the idle timeout may end it
	start := time.Now()
	if _, code := download(context.Background(), a, tA, assetA); code == "" || time.Since(start) > 10*time.Second {
		t.Fatalf("stalled download: code=%q after %s", code, time.Since(start))
	}
	// Headers arrived but not a single body byte follows: idle as well.
	m.stallHead = true
	got := make(chan string, 1)
	ctx, stop := context.WithCancel(context.Background())
	defer stop()
	go func() { _, code := download(ctx, a, tA, assetA); got <- code }()
	select {
	case code := <-got:
		if code != errs.DependencyUnavailable {
			t.Fatalf("headers-only stall: %s", code)
		}
	case <-time.After(5 * time.Second):
		stop()
		<-got
		t.Fatal("a body that never starts after the headers must be aborted by the idle timeout")
	}
	m.stallHead = false
	// The server working before it answers (hashing the object before the first byte) is not
	// an idle stall: only the window applies until the headers arrive.
	m.stall, m.slowHead = false, 700*time.Millisecond
	if b, code := download(context.Background(), a, tA, assetA); code != "" || string(b) != "PK-container-bytes" {
		t.Fatalf("download aborted while the server prepared it: %q %s", b, code)
	}
	m.slowHead = 0
	// A slow download that keeps moving runs past the idle span (no total cap).
	m.stall, m.trickle = false, true
	if b, code := download(context.Background(), a, tA, assetA); code != "" || string(b) != "PK-container-bytes" {
		t.Fatalf("slow but progressing download aborted: %q %s", b, code)
	}
}

// The helper uses the CA file only while it is still the certificate the user confirmed
// (BB_CA_SHA256 from the viewer); a replaced file is refused before any connection.
func TestConfigRechecksTheConfirmedCA(t *testing.T) {
	dir := t.TempDir()
	mk := func() []byte {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "bb dev CA"}, NotBefore: time.Now(), NotAfter: time.Now().Add(time.Hour),
			IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
		der, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	}
	ca := filepath.Join(dir, "ca.pem")
	_ = os.WriteFile(ca, mk(), 0o600)
	good := checkCA(ca, func(*x509.Certificate) bool { return false }).SHA256
	old := http.DefaultTransport.(*http.Transport).TLSClientConfig
	t.Cleanup(func() { http.DefaultTransport.(*http.Transport).TLSClientConfig = old })
	for k, v := range map[string]string{"BB_PLATFORM_URL": "https://p.example", "BB_TOKEN_ENDPOINT": "https://i.example/t", "BB_AUTH_ENDPOINT": "https://i.example/a",
		"BB_CLIENT_ID": "c", "BB_CA_FILE": ca, "BB_AUDIT_LOG": filepath.Join(dir, "audit"), "BB_CA_SHA256": strings.ToUpper(good)} {
		t.Setenv(k, v)
	}
	if _, err := config(); err != nil {
		t.Fatalf("confirmed CA refused: %v", err)
	}
	_ = os.WriteFile(ca, mk(), 0o600) // replaced after confirmation
	if _, err := config(); err == nil || !strings.Contains(err.Error(), "BB_CA_SHA256") {
		t.Fatalf("a replaced CA file must be refused: %v", err)
	}
}

// After the last request byte the server validates and stores the upload; that wait is
// bounded by the transfer window, not by the idle timeout.
func TestUploadWaitsForTheServerAfterTheLastByte(t *testing.T) {
	fakeTDF(t)
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	old := transferIdleFor
	transferIdleFor = func() time.Duration { return 300 * time.Millisecond }
	t.Cleanup(func() { transferIdleFor = old })
	m.slowHead = 900 * time.Millisecond
	if res, code := uploadWith(t, m, testSession(t, m), pdfFile(t)); code != "" || res.Result != "uploaded" {
		t.Fatalf("upload aborted while the server worked: %+v %s", res, code)
	}
}

// The catalog follows next_cursor for owners/admins/members (bounded) so documents beyond
// the first page can be opened and uploaded; a guest list is never paged (the server
// refuses cursors) and a "more" signal there becomes a truncation notice.
func TestCatalogFollowsCursorsBounded(t *testing.T) {
	key, _ := dpop.NewKey()
	m := newMockAPI(t, key)
	a := testSession(t, m).client(m.srv.URL)
	a.hc = m.srv.Client()
	m.pages = 3
	ts, code := catalog(context.Background(), a)
	if code != "" || len(ts[0].Assets) != 300 || ts[0].Notice != "" || ts[0].Assets[299].ID != "a0a0a0a0-0000-4000-8000-000000000299" {
		t.Fatalf("paged catalog: code=%s n=%d notice=%q", code, len(ts[0].Assets), ts[0].Notice)
	}
	m.pages = catalogMaxPages + 1
	ts, _ = catalog(context.Background(), a)
	if len(ts[0].Assets) != catalogMaxPages*100 || ts[0].Notice != "CATALOG_TRUNCATED" {
		t.Fatalf("bounded paging: n=%d notice=%q", len(ts[0].Assets), ts[0].Notice)
	}
	m.pages, m.guestMore = 1, true
	ts, _ = catalog(context.Background(), a)
	if ts[1].Role != "guest" || len(ts[1].Assets) != 1 || ts[1].Notice != "CATALOG_TRUNCATED" {
		t.Fatalf("guest list must not be paged; more -> notice: %+v", ts[1])
	}
}
