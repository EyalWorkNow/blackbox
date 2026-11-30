package main

// Adversarial tests of `bbhelper open` (verify/adversarial-matrix, docs/security/adversarial-matrix.md):
//   - malicious containers (path tricks, zip bombs, oversized/deeply nested manifests, foreign KAS
//     URLs) are refused BEFORE any network connection is made;
//   - an unavailable, refusing or impersonated authorization service (capability endpoint) or key
//     service fails closed: a deny decision, no plaintext.
// The network side is a counting TLS listener trusted through BB_CA_FILE, exactly as the
// helper trusts the dev CA in the real stack.

import (
	"archive/zip"
	"bytes"
	"compress/flate"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"hash/crc32"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/oauth2"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
)

const advTenant = "a1a1a1a1-0000-4000-8000-00000000000a"

// probe is a TLS server that counts every TCP connection it accepts.
type probe struct {
	srv   *httptest.Server
	conns atomic.Int64
	reqs  atomic.Int64
}

func newProbe(t *testing.T, h http.HandlerFunc) *probe {
	p := &probe{}
	p.srv = httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.reqs.Add(1)
		h(w, r)
	}))
	p.srv.Config.ConnState = func(_ net.Conn, s http.ConnState) {
		if s == http.StateNew {
			p.conns.Add(1)
		}
	}
	p.srv.StartTLS()
	t.Cleanup(p.srv.Close)
	return p
}

func pemFile(t *testing.T, der []byte) string {
	f := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(f, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return f
}

// configure points every endpoint of the helper at url and trusts only caFile.
func configure(t *testing.T, url, caFile string) string {
	audit := filepath.Join(t.TempDir(), "audit.jsonl")
	for k, v := range map[string]string{
		"BB_PLATFORM_URL": url, "BB_KAS_URL": url, "BB_KAS_ALLOWLIST": url, "BB_TOKEN_ENDPOINT": url + "/token",
		"BB_AUTH_ENDPOINT": url + "/auth", "BB_CLIENT_ID": "bb-dev-cli", "BB_CA_FILE": caFile, "BB_AUDIT_LOG": audit,
	} {
		t.Setenv(k, v)
	}
	return audit
}

func advPolicy(attrs ...string) string {
	var da []map[string]string
	for _, a := range attrs {
		da = append(da, map[string]string{"attribute": a})
	}
	b, _ := json.Marshal(map[string]any{"uuid": "p", "body": map[string]any{"dataAttributes": da, "dissem": []string{}}})
	return base64.StdEncoding.EncodeToString(b)
}

func advManifest(kas string, mut func(m map[string]any)) []byte {
	m := map[string]any{
		"encryptionInformation": map[string]any{
			"type":      "split",
			"policy":    advPolicy(profile.TenantFQN(advTenant), profile.AssetFQN(advTenant), profile.ClassificationFQN("confidential")),
			"keyAccess": []any{map[string]any{"type": "wrapped", "url": kas, "protocol": "kas", "kid": "r1"}},
		},
		"payload":    map[string]any{"type": "reference", "url": "0.payload", "protocol": "zip", "mimeType": "application/pdf", "isEncrypted": true},
		"assertions": []any{map[string]any{"id": profile.MetaAssertionID, "statement": map[string]any{"format": "json", "value": `{"profile":"bbx-tdf3-v1","asset_id":"` + advTenant + `","version_id":"` + advTenant + `"}`}}},
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	return b
}

type entry struct {
	name string
	data []byte
}

func zipOf(t *testing.T, es ...entry) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range es {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(e.data)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// bomb is a deflated entry of n zero bytes. With lie, the local and central headers claim
// 100 bytes uncompressed, so only a bounded reader protects the process.
func bomb(t *testing.T, name string, n int64, lie bool, extra ...entry) []byte {
	var comp bytes.Buffer
	fw, _ := flate.NewWriter(&comp, flate.BestSpeed)
	zero := make([]byte, 1<<20)
	crc := crc32.NewIEEE()
	for left := n; left > 0; left -= int64(len(zero)) {
		c := zero
		if left < int64(len(c)) {
			c = c[:left]
		}
		_, _ = fw.Write(c)
		_, _ = crc.Write(c)
	}
	_ = fw.Close()
	size := uint64(n)
	if lie {
		size = 100
	}
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.CreateRaw(&zip.FileHeader{Name: name, Method: zip.Deflate, CRC32: crc.Sum32(), CompressedSize64: uint64(comp.Len()), UncompressedSize64: size})
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write(comp.Bytes())
	for _, e := range extra {
		w, _ := zw.CreateHeader(&zip.FileHeader{Name: e.name, Method: zip.Store})
		_, _ = w.Write(e.data)
	}
	_ = zw.Close()
	return buf.Bytes()
}

// openAs runs `bbhelper open` in-process. With a non-nil session it is fed on stdin
// (--session-stdin), as the desktop viewer does.
func openAs(t *testing.T, container []byte, sess []byte) (openResult, int, string) {
	f := filepath.Join(t.TempDir(), "in.blackbox")
	if err := os.WriteFile(f, container, 0o600); err != nil {
		t.Fatal(err)
	}
	args := []string{"open", "--file", f}
	if sess != nil {
		in := filepath.Join(t.TempDir(), "stdin")
		_ = os.WriteFile(in, sess, 0o600)
		fh, err := os.Open(in)
		if err != nil {
			t.Fatal(err)
		}
		old := os.Stdin
		os.Stdin = fh
		t.Cleanup(func() { os.Stdin = old; fh.Close() })
		args = append(args, "--session-stdin")
	}
	var so, se bytes.Buffer
	rc := run(args, &so, &se)
	var r openResult
	if rc == 0 {
		if err := json.Unmarshal(so.Bytes(), &r); err != nil {
			t.Fatalf("open output not JSON: %q", so.String())
		}
	}
	return r, rc, se.String()
}

// fakeJWT builds an unsigned, JWT-shaped token (sub=alice) at run time; it authenticates nothing.
func fakeJWT(head, sig string) string {
	return head + "." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"alice"}`)) + "." + sig
}

func validSession(t *testing.T) []byte {
	key, _ := dpop.NewKey()
	s := encodeSession(key, &oauth2.Token{AccessToken: fakeJWT("h", "s"), Expiry: time.Now().Add(10 * time.Minute)})
	b, _ := json.Marshal(s)
	return b
}

func auditHas(t *testing.T, path, decision, reason string) bool {
	b, _ := os.ReadFile(path)
	return bytes.Contains(b, []byte(`"decision":"`+decision+`"`)) && bytes.Contains(b, []byte(`"reason_code":"`+reason+`"`))
}

// TestMaliciousContainerRefusedBeforeNetwork: a hostile .blackbox file (e.g. a document planted
// in object storage or mailed to a user) is refused by the profile validator before bbhelper
// opens any connection, with bounded memory, and the refusal is audited.
func TestMaliciousContainerRefusedBeforeNetwork(t *testing.T) {
	p := newProbe(t, func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	kas := p.srv.URL
	audit := configure(t, kas, pemFile(t, p.srv.Certificate().Raw))
	good := advManifest(kas, nil)
	deep := []byte(strings.Repeat("[", 900_000))
	cases := []struct {
		name string
		box  []byte
	}{
		{"path traversal entry ../0.manifest.json", zipOf(t, entry{"../0.manifest.json", good}, entry{"0.payload", []byte("ct")})},
		{"absolute entry /0.payload", zipOf(t, entry{"0.manifest.json", good}, entry{"/0.payload", []byte("ct")})},
		{"dot-slash entry ./0.payload", zipOf(t, entry{"0.manifest.json", good}, entry{"./0.payload", []byte("ct")})},
		{"backslash entry ..\\0.payload", zipOf(t, entry{"0.manifest.json", good}, entry{"..\\0.payload", []byte("ct")})},
		{"case-folded entry 0.MANIFEST.json", zipOf(t, entry{"0.MANIFEST.json", good}, entry{"0.payload", []byte("ct")})},
		{"NUL in entry name", zipOf(t, entry{"0.manifest.json\x00.txt", good}, entry{"0.payload", []byte("ct")})},
		{"duplicate manifest (second one hostile)", zipOf(t, entry{"0.manifest.json", good}, entry{"0.manifest.json", advManifest("https://evil.invalid", nil)}, entry{"0.payload", nil})},
		{"zip bomb manifest, honest header (256 MiB declared)", bomb(t, "0.manifest.json", 256<<20, false, entry{"0.payload", nil})},
		{"zip bomb manifest, LYING header (claims 100 B, inflates to 256 MiB)", bomb(t, "0.manifest.json", 256<<20, true, entry{"0.payload", nil})},
		{"manifest 900k nested JSON arrays", zipOf(t, entry{"0.manifest.json", deep}, entry{"0.payload", nil})},
		{"KAS URL with userinfo to a foreign host", zipOf(t, entry{"0.manifest.json", advManifest("https://"+strings.TrimPrefix(kas, "https://")+"@evil.invalid", nil)}, entry{"0.payload", nil})},
		{"KAS URL differs by trailing slash", zipOf(t, entry{"0.manifest.json", advManifest(kas+"/", nil)}, entry{"0.payload", nil})},
		{"payload reference to an external URL", zipOf(t, entry{"0.manifest.json", advManifest(kas, func(m map[string]any) {
			m["payload"].(map[string]any)["url"] = kas + "/exfil"
		})}, entry{"0.payload", nil})},
		{"oversized policy (70 KiB)", zipOf(t, entry{"0.manifest.json", advManifest(kas, func(m map[string]any) {
			m["encryptionInformation"].(map[string]any)["policy"] = strings.Repeat("A", 70<<10)
		})}, entry{"0.payload", nil})},
		{"policy without tenant/asset (upstream would skip the PDP)", zipOf(t, entry{"0.manifest.json", advManifest(kas, func(m map[string]any) {
			m["encryptionInformation"].(map[string]any)["policy"] = advPolicy()
		})}, entry{"0.payload", nil})},
		{"mime type with HTML parameters", zipOf(t, entry{"0.manifest.json", advManifest(kas, func(m map[string]any) {
			m["payload"].(map[string]any)["mimeType"] = "text/html; charset=utf-8"
		})}, entry{"0.payload", nil})},
		{"not a zip (HTML polyglot)", []byte("<html><script>fetch('" + kas + "')</script></html>")},
	}
	for _, c := range cases {
		runtime.GC()
		var before, after runtime.MemStats
		runtime.ReadMemStats(&before)
		start := time.Now()
		r, rc, se := openAs(t, c.box, validSession(t)) // as the viewer calls it: a session is present
		runtime.ReadMemStats(&after)
		alloc := (after.TotalAlloc - before.TotalAlloc) >> 20
		took := time.Since(start)
		t.Logf("%-62s -> rc=%d decision=%s reason=%s conns=%d alloc=%dMiB took=%s", c.name, rc, r.Decision, r.ReasonCode, p.conns.Load(), alloc, took.Round(time.Millisecond))
		if rc != 0 || r.Decision != "deny" || r.ContentB64 != "" || (r.ReasonCode != "UNSUPPORTED_FORMAT" && r.ReasonCode != "ACCESS_DENIED") {
			t.Errorf("%s: rc=%d decision=%q reason=%q stderr=%q, want a deny UNSUPPORTED_FORMAT/ACCESS_DENIED", c.name, rc, r.Decision, r.ReasonCode, se)
		}
		if n := p.conns.Load(); n != 0 {
			t.Fatalf("%s: %d network connection(s) before the container was validated", c.name, n)
		}
		if alloc > 64 || took > 10*time.Second {
			t.Errorf("%s: unbounded work: %d MiB allocated, %s", c.name, alloc, took)
		}
		if !auditHas(t, audit, "deny", r.ReasonCode) {
			t.Errorf("%s: refusal not audited", c.name)
		}
	}
	// Positive control: the same probe DOES see traffic once a well-formed container is opened
	// with a session (the capability request), so "0 connections" above is meaningful.
	r, rc, _ := openAs(t, zipOf(t, entry{"0.manifest.json", good}, entry{"0.payload", []byte("ct")}), validSession(t))
	t.Logf("control: well-formed container -> rc=%d decision=%s reason=%s conns=%d", rc, r.Decision, r.ReasonCode, p.conns.Load())
	if p.conns.Load() == 0 {
		t.Fatal("control: a well-formed container made no request; the probe is not observing the helper")
	}
}

// rogueCert is a self-signed certificate for 127.0.0.1 that the helper does not trust.
func rogueCert(t *testing.T) tls.Certificate {
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(7), Subject: pkix.Name{CommonName: "rogue"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.ParseIP("127.0.0.1")}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: k}
}

// TestAuthorizationOrKeyServiceUnavailableFailsClosed: with a valid session and a well-formed
// container, every failure of the capability (authorization) endpoint or the key service
// ends in a deny decision without plaintext.
func TestAuthorizationOrKeyServiceUnavailableFailsClosed(t *testing.T) {
	type tc struct {
		name    string
		handler http.HandlerFunc
		want    []string
	}
	capOK := func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/bb/v1/kas-capability/") {
			_, _ = w.Write([]byte(`{"access_token":"` + fakeJWT("cap", "sig") + `","expires_in":60}`))
			return
		}
		w.WriteHeader(http.StatusServiceUnavailable) // key service (KAS rewrap / platform) down
	}
	cases := []tc{
		{"capability endpoint 503 (control plane down)", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) }, []string{"DEPENDENCY_UNAVAILABLE"}},
		{"capability endpoint 403 (control plane denies)", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusForbidden) }, []string{"ACCESS_DENIED"}},
		{"capability endpoint 200 without a token", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte(`{}`)) }, []string{"DEPENDENCY_UNAVAILABLE"}},
		{"capability endpoint 200 with a 4 MiB body", func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte(`{"access_token":"` + strings.Repeat("a", 4<<20) + `"}`))
		}, []string{"DEPENDENCY_UNAVAILABLE"}},
		{"capability issued, key service (KAS) 503", capOK, []string{"DEPENDENCY_UNAVAILABLE", "INTERNAL", "ACCESS_DENIED"}},
	}
	for _, c := range cases {
		p := newProbe(t, c.handler)
		audit := configure(t, p.srv.URL, pemFile(t, p.srv.Certificate().Raw))
		box := zipOf(t, entry{"0.manifest.json", advManifest(p.srv.URL, nil)}, entry{"0.payload", []byte("ct")})
		r, rc, se := openAs(t, box, validSession(t))
		t.Logf("%-48s -> rc=%d decision=%s reason=%s requests=%d", c.name, rc, r.Decision, r.ReasonCode, p.reqs.Load())
		if rc != 0 || r.Decision != "deny" || r.ContentB64 != "" || !slices.Contains(c.want, r.ReasonCode) {
			t.Errorf("%s: rc=%d decision=%q reason=%q stderr=%q, want deny %v", c.name, rc, r.Decision, r.ReasonCode, se, c.want)
		}
		if p.reqs.Load() == 0 {
			t.Errorf("%s: the endpoint was never asked; the case did not exercise it", c.name)
		}
		if !auditHas(t, audit, "deny", r.ReasonCode) {
			t.Errorf("%s: deny not audited", c.name)
		}
	}

	// Endpoint gone (connection refused).
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	addr := ln.Addr().String()
	ln.Close()
	p := newProbe(t, func(http.ResponseWriter, *http.Request) {})
	configure(t, "https://"+addr, pemFile(t, p.srv.Certificate().Raw))
	r, rc, _ := openAs(t, zipOf(t, entry{"0.manifest.json", advManifest("https://"+addr, nil)}, entry{"0.payload", []byte("ct")}), validSession(t))
	t.Logf("%-48s -> rc=%d decision=%s reason=%s", "capability endpoint unreachable", rc, r.Decision, r.ReasonCode)
	// DESKTOP-PRODUCT: a transport failure on the capability request is the distinct, still
	// fail-closed code OFFLINE (no response at all), not DEPENDENCY_UNAVAILABLE.
	if rc != 0 || r.Decision != "deny" || r.ReasonCode != "OFFLINE" {
		t.Errorf("unreachable: rc=%d decision=%q reason=%q", rc, r.Decision, r.ReasonCode)
	}

	// Impersonated endpoint: a certificate not issued by the trusted CA (network attacker).
	var seenToken atomic.Bool
	rogue := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			seenToken.Store(true)
		}
		_, _ = w.Write([]byte(`{"access_token":"x","expires_in":60}`))
	}))
	rogue.TLS = &tls.Config{Certificates: []tls.Certificate{rogueCert(t)}}
	rogue.StartTLS()
	defer rogue.Close()
	trusted := newProbe(t, func(http.ResponseWriter, *http.Request) {})
	configure(t, rogue.URL, pemFile(t, trusted.srv.Certificate().Raw))
	r, rc, _ = openAs(t, zipOf(t, entry{"0.manifest.json", advManifest(rogue.URL, nil)}, entry{"0.payload", []byte("ct")}), validSession(t))
	t.Logf("%-48s -> rc=%d decision=%s reason=%s bearer_reached_server=%v", "impersonated endpoint (untrusted certificate)", rc, r.Decision, r.ReasonCode, seenToken.Load())
	if rc != 0 || r.Decision != "deny" || r.ReasonCode != "DEPENDENCY_UNAVAILABLE" || seenToken.Load() {
		t.Errorf("impersonated endpoint: rc=%d decision=%q reason=%q token sent=%v", rc, r.Decision, r.ReasonCode, seenToken.Load())
	}
}
