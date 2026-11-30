//go:build ent

// Package enttest is the Enterprise vertical-slice end-to-end demo (make ent-demo).
// It runs against the REAL stack started by infra/dev/opentdf/up.sh: pinned OpenTDF
// platform v0.31.0 (KAS), Keycloak, PostgreSQL, the BLACKBOX gateway and the control-plane
// decision endpoint (bb.access_allowed + revocation ledger), TLS on every hop. Nothing is
// mocked; every step prints the observed result. It never skips: a missing stack fails.
package enttest

import (
	"archive/zip"
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"google.golang.org/protobuf/encoding/protojson"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/devtls"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
)

type demo struct {
	t   *testing.T
	dir string
	bin map[string]string
	// keys: each user's persistent DPoP key = their enrolled device key (device binding is
	// required on the demo stack). bbhelper open/enroll receive it via --session-stdin.
	keys map[string]jwk.Key
}

func (d *demo) must(k string) string {
	v := os.Getenv(k)
	if v == "" {
		d.t.Fatalf("PRECONDITION FAILED: %s not set; run via make ent-demo (stack must be up)", k)
	}
	return v
}

func say(format string, a ...any) { fmt.Printf(format+"\n", a...) }

func (d *demo) step(id, title string) { say("\n=== STEP %s: %s", id, title) }

func (d *demo) check(id string, ok bool, format string, a ...any) {
	msg := fmt.Sprintf(format, a...)
	if ok {
		say("    PASS [%s] %s", id, msg)
		return
	}
	say("    FAIL [%s] %s", id, msg)
	d.t.Fatalf("STEP %s FAILED: %s", id, msg)
}

func (d *demo) build() {
	d.bin = map[string]string{}
	for _, c := range []string{"bbhelper:.", "bbent-fixture:./cmd/bbent-fixture", "bbent-admin:./cmd/bbent-admin"} {
		name, pkg, _ := strings.Cut(c, ":")
		out := filepath.Join(d.dir, name)
		cmd := exec.Command("go", "build", "-trimpath", "-o", out, pkg)
		cmd.Dir = ".."
		if b, err := cmd.CombinedOutput(); err != nil {
			d.t.Fatalf("build %s: %v\n%s", name, err, b)
		}
		d.bin[name] = out
	}
}

// login names a user and the OAuth client/realm they log in with (PKCE).
type login struct{ user, pass, client, authEP, tokEP string }

type openRes struct {
	Decision   string `json:"decision"`
	Mime       string `json:"mime"`
	ContentB64 string `json:"content_b64"`
	ReasonCode string `json:"reason_code"`
	Message    string `json:"message"`
}

// helper runs bbhelper as u. bbhelper prints its PKCE authorization URL on stderr; the test
// plays the user's browser against the real Keycloak login form.
func (d *demo) helper(u login, args ...string) (string, error) {
	var stdin []byte
	if k := d.keys[u.user]; k != nil && len(args) > 0 && (args[0] == "open" || args[0] == "enroll") {
		raw, _ := json.Marshal(k)
		stdin, _ = json.Marshal(map[string]json.RawMessage{"dpop_jwk": raw})
		args = append(args, "--session-stdin")
	}
	cmd := exec.Command(d.bin["bbhelper"], args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	cmd.Env = append(os.Environ(), "BB_CLIENT_ID="+u.client, "BB_AUTH_ENDPOINT="+u.authEP, "BB_TOKEN_ENDPOINT="+u.tokEP,
		"BB_AUDIT_LOG="+filepath.Join(d.dir, "client-audit.jsonl"))
	var so bytes.Buffer
	cmd.Stdout = &so
	pr, err := cmd.StderrPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	var se strings.Builder
	sc := bufio.NewScanner(pr)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := sc.Text()
		if au, ok := strings.CutPrefix(line, "BB_LOGIN_URL "); ok {
			go func() {
				if err := agentFor(u.user, u.pass)(context.Background(), au); err != nil {
					fmt.Printf("    (login agent: %v)\n", err)
				}
			}()
			continue
		}
		se.WriteString(line + "\n")
	}
	if err := cmd.Wait(); err != nil {
		return so.String(), fmt.Errorf("%v: %s", err, strings.TrimSpace(se.String()))
	}
	return so.String(), nil
}

func (d *demo) open(file string, u login) openRes {
	out, err := d.helper(u, "open", "--file", file)
	if err != nil {
		d.t.Fatalf("bbhelper open: %v", err)
	}
	var r openRes
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		d.t.Fatalf("bbhelper open output not JSON: %q", out)
	}
	return r
}

func (d *demo) admin(args ...string) string {
	cmd := exec.Command(d.bin["bbent-admin"], args...)
	cmd.Env = append(os.Environ(), "BB_AUDIT_LOG="+filepath.Join(d.dir, "admin-audit.jsonl"))
	b, err := cmd.CombinedOutput()
	if err != nil {
		d.t.Fatalf("bbent-admin %v: %v\n%s", args, err, b)
	}
	return strings.TrimSpace(string(b))
}

// adminAs runs bbent-admin for a command that logs a person in (device administration):
// the login line on stderr is answered by the test browser agent as u.
func (d *demo) adminAs(u login, args ...string) (string, error) {
	cmd := exec.Command(d.bin["bbent-admin"], args...)
	cmd.Env = append(os.Environ(), "BB_AUDIT_LOG="+filepath.Join(d.dir, "admin-audit.jsonl"))
	var so bytes.Buffer
	cmd.Stdout = &so
	pr, err := cmd.StderrPipe()
	if err != nil {
		return "", err
	}
	if err := cmd.Start(); err != nil {
		return "", err
	}
	var se strings.Builder
	sc := bufio.NewScanner(pr)
	for sc.Scan() {
		if au, ok := strings.CutPrefix(sc.Text(), "BB_LOGIN_URL "); ok {
			go func() { _ = agentFor(u.user, u.pass)(context.Background(), au) }()
			continue
		}
		se.WriteString(sc.Text() + "\n")
	}
	err = cmd.Wait()
	if err != nil {
		return so.String(), fmt.Errorf("%v: %s", err, strings.TrimSpace(se.String()))
	}
	return strings.TrimSpace(so.String()), nil
}

func sum(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

func claims(tok string) map[string]any {
	parts := strings.Split(tok, ".")
	if len(parts) != 3 {
		return nil
	}
	raw, _ := base64.RawURLEncoding.DecodeString(parts[1])
	m := map[string]any{}
	_ = json.Unmarshal(raw, &m)
	return m
}

// readZip returns the entries of a container.
func readZip(t *testing.T, path string) map[string][]byte {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	out := map[string][]byte{}
	for _, f := range zr.File {
		rc, _ := f.Open()
		out[f.Name], _ = io.ReadAll(rc)
		rc.Close()
	}
	return out
}

// rewriteZip writes src to dst with entry name replaced by mutate(content).
func rewriteZip(t *testing.T, src, dst, name string, mutate func([]byte) []byte) {
	b, _ := os.ReadFile(src)
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	zw := zip.NewWriter(&out)
	for _, f := range zr.File {
		rc, _ := f.Open()
		c, _ := io.ReadAll(rc)
		rc.Close()
		if f.Name == name {
			c = mutate(c)
		}
		w, err := zw.CreateHeader(&zip.FileHeader{Name: f.Name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write(c)
	}
	_ = zw.Close()
	if err := os.WriteFile(dst, out.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
}

func mutateManifest(f func(m map[string]any)) func([]byte) []byte {
	return func(b []byte) []byte {
		m := map[string]any{}
		_ = json.Unmarshal(b, &m)
		f(m)
		o, _ := json.Marshal(m)
		return o
	}
}

// rewritePolicy rewrites the container's (bound) policy text, every old -> new, and keeps
// the informational meta assertion consistent so only the policy binding can catch it.
func rewritePolicy(t *testing.T, src, dst string, pairs ...string) {
	rewriteZip(t, src, dst, "0.manifest.json", mutateManifest(func(m map[string]any) {
		ei := m["encryptionInformation"].(map[string]any)
		p, _ := base64.StdEncoding.DecodeString(ei["policy"].(string))
		for i := 0; i+1 < len(pairs); i += 2 {
			p = bytes.ReplaceAll(p, []byte(pairs[i]), []byte(pairs[i+1]))
		}
		ei["policy"] = base64.StdEncoding.EncodeToString(p)
		if as, ok := m["assertions"].([]any); ok {
			for _, a := range as {
				st := a.(map[string]any)["statement"].(map[string]any)
				v := st["value"].(string)
				for i := 0; i+1 < len(pairs); i += 2 {
					v = strings.ReplaceAll(v, pairs[i], pairs[i+1])
				}
				st["value"] = v
			}
		}
	}))
}

// rawResult is the outcome of a hand-built rewrap request.
type rawResult struct {
	status  int
	body    string
	permit  bool
	keyLen  int // bytes of the DEK share recovered with our ephemeral private key
	kasCode string
	// again resends the identical request bytes to base (Host header kept as the original
	// target's, as a gateway forwarding to KAS would): a captured-request replay.
	again func(base string) rawResult
}

type kaoOf struct {
	policy string
	kao    *kaspb.KeyAccess
}

func kaoFrom(t *testing.T, container string) kaoOf {
	ents := readZip(t, container)
	var mf struct {
		EncryptionInformation struct {
			Policy    string            `json:"policy"`
			KeyAccess []json.RawMessage `json:"keyAccess"`
		} `json:"encryptionInformation"`
	}
	if err := json.Unmarshal(ents["0.manifest.json"], &mf); err != nil {
		t.Fatal(err)
	}
	var kao kaspb.KeyAccess
	if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(mf.EncryptionInformation.KeyAccess[0], &kao); err != nil {
		t.Fatalf("kao: %v", err)
	}
	return kaoOf{mf.EncryptionInformation.Policy, &kao}
}

// rawRewrap sends a fully valid, hand-built OpenTDF v2 rewrap request (SRT signed by the DPoP
// key, DPoP proof with ath, ephemeral RSA client key) for the containers' KAOs to target.
// Several containers produce one request with several policies.
func rawRewrap(t *testing.T, target, tok string, key jwk.Key, containers ...string) rawResult {
	priv, _ := rsa.GenerateKey(rand.Reader, 2048)
	der, _ := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	ur := &kaspb.UnsignedRewrapRequest{ClientPublicKey: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}
	for i, c := range containers {
		k := kaoFrom(t, c)
		ur.Requests = append(ur.Requests, &kaspb.UnsignedRewrapRequest_WithPolicyRequest{
			Policy:           &kaspb.UnsignedRewrapRequest_WithPolicy{Id: fmt.Sprintf("policy-%d", i), Body: k.policy},
			KeyAccessObjects: []*kaspb.UnsignedRewrapRequest_WithKeyAccessObject{{KeyAccessObjectId: "kao-0", KeyAccessObject: k.kao}},
		})
	}
	rb, _ := protojson.Marshal(ur)
	now := time.Now()
	st, _ := jwt.NewBuilder().Claim("requestBody", string(rb)).IssuedAt(now).Expiration(now.Add(time.Minute)).Build()
	srt, err := jwt.Sign(st, jwt.WithKey(jwa.ES256, key))
	if err != nil {
		t.Fatal(err)
	}
	body, _ := protojson.Marshal(&kaspb.RewrapRequest{SignedRequestToken: string(srt)})
	u := target + "/kas.AccessService/Rewrap"
	proof, err := dpop.Proof(key, http.MethodPost, u, tok)
	if err != nil {
		t.Fatal(err)
	}
	var send func(base string) rawResult
	send = func(base string) rawResult {
		req, _ := http.NewRequest(http.MethodPost, base+"/kas.AccessService/Rewrap", bytes.NewReader(body))
		req.Host = req.URL.Host
		if base != target {
			req.Host = strings.TrimPrefix(target, "https://")
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Connect-Protocol-Version", "1")
		req.Header.Set("Authorization", "DPoP "+tok)
		req.Header.Set("DPoP", proof)
		r := sendRewrap(req, priv)
		r.again = send
		return r
	}
	return send(target)
}

func sendRewrap(req *http.Request, priv *rsa.PrivateKey) rawResult {
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return rawResult{status: -1, body: err.Error()}
	}
	defer resp.Body.Close()
	rbody, _ := io.ReadAll(resp.Body)
	r := rawResult{status: resp.StatusCode, body: strings.TrimSpace(string(rbody))}
	if len(r.body) > 160 {
		r.body = r.body[:160] + "..."
	}
	if resp.StatusCode == http.StatusOK {
		var rr kaspb.RewrapResponse
		if err := (protojson.UnmarshalOptions{DiscardUnknown: true}).Unmarshal(rbody, &rr); err == nil {
			for _, pr := range rr.GetResponses() {
				for _, kr := range pr.GetResults() {
					if kr.GetStatus() == "permit" && len(kr.GetKasWrappedKey()) > 0 {
						r.permit = true
						if k, err := rsa.DecryptOAEP(sha1.New(), rand.Reader, priv, kr.GetKasWrappedKey(), nil); err == nil {
							r.keyLen = len(k)
						}
					} else {
						r.kasCode = kr.GetStatus() + ":" + kr.GetError()
					}
				}
			}
		}
	}
	return r
}

func (r rawResult) String() string {
	return fmt.Sprintf("HTTP %d permit=%v dek_share_bytes=%d %s body=%s", r.status, r.permit, r.keyLen, r.kasCode, r.body)
}

func docker(t *testing.T, args ...string) {
	if b, err := exec.Command("docker", args...).CombinedOutput(); err != nil {
		t.Fatalf("docker %v: %v %s", args, err, b)
	}
}

// superSQL runs statements one by one as the dev container's superuser (local socket).
func superSQL(t *testing.T, container, sql string) string {
	t.Helper()
	cmd := exec.Command("docker", "exec", "-i", container, "psql", "-U", "postgres", "-d", "postgres", "-q", "-v", "ON_ERROR_STOP=1", "-At", "-f", "-")
	cmd.Stdin = strings.NewReader(sql)
	b, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("psql in %s: %v %s", container, err, b)
	}
	return string(b)
}

func dockerLogs(t *testing.T, container string) string {
	t.Helper()
	b, err := exec.Command("docker", "logs", container).CombinedOutput()
	if err != nil {
		t.Fatalf("docker logs %s: %v", container, err)
	}
	return string(b)
}

// checkpointAt returns the highest ledger seq the reconciler's writer logged as checkpointed.
func checkpointAt(t *testing.T, container string) int {
	best := -1
	for _, line := range strings.Split(dockerLogs(t, container), "\n") {
		var m struct {
			Msg string `json:"msg"`
			Seq int    `json:"seq"`
		}
		if json.Unmarshal([]byte(line), &m) == nil && (m.Msg == "checkpoint written") && m.Seq > best {
			best = m.Seq
		}
	}
	return best
}

func atoi(s string) int {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil {
		return -1
	}
	return n
}

func TestEnterpriseDemo(t *testing.T) {
	d := &demo{t: t, dir: t.TempDir()}
	gw, direct, control := d.must("BB_PLATFORM_URL"), d.must("BB_DIRECT_KAS_URL"), d.must("BB_CONTROL_URL")
	caFile := d.must("BB_CA_FILE")
	authEP, tokEP := d.must("BB_AUTH_ENDPOINT"), d.must("BB_TOKEN_ENDPOINT")
	otherAuth, otherTok := d.must("BB_OTHER_AUTH_ENDPOINT"), d.must("BB_OTHER_TOKEN_ENDPOINT")
	tenantA, tenantB := d.must("BB_TENANT_A"), d.must("BB_TENANT_B")
	assetA, assetB := d.must("BB_ASSET_A"), d.must("BB_ASSET_B")
	grantAliceA := d.must("BB_GRANT_ALICE_A")
	aliceSub := d.must("BB_ALICE_SUB")
	aliceP, bobP, carolP := d.must("BB_ALICE_PASSWORD"), d.must("BB_BOB_PASSWORD"), d.must("BB_CAROL_PASSWORD")
	dave := login{"dave", d.must("BB_DAVE_PASSWORD"), "bb-dev-cli", authEP, tokEP}
	allow := strings.Split(d.must("BB_KAS_ALLOWLIST"), ",")
	if err := devtls.InstallDefault(caFile); err != nil { // the test's own HTTP clients trust only the dev CA
		t.Fatal(err)
	}
	d.build()
	ctx := context.Background()
	alice := login{"alice", aliceP, "bb-dev-cli", authEP, tokEP}
	bob := login{"bob", bobP, "bb-dev-cli", authEP, tokEP}
	carol := login{"carol", carolP, "bb-dev-cli", authEP, tokEP}
	aliceKey, _ := dpop.NewKey()
	carolKey, _ := dpop.NewKey()
	bobKey, _ := dpop.NewKey()
	d.keys = map[string]jwk.Key{"alice": aliceKey, "bob": bobKey, "carol": carolKey}
	tokenFor := func(u login, key jwk.Key) string {
		tk, err := pkceToken(ctx, u.authEP, u.tokEP, u.client, u.user, u.pass, key)
		if err != nil {
			t.Fatalf("%s login (PKCE): %v", u.user, err)
		}
		return tk
	}

	d.step("0", "preflight: real services reachable over TLS (dev CA only)")
	for _, u := range []string{gw + "/healthz", direct + "/healthz", control + "/v1/healthz"} {
		code := -1
		c := &http.Client{Timeout: 10 * time.Second}
		if strings.HasPrefix(u, control) {
			c = mtlsClient(t, caFile, d.must("BB_ADMIN_CERT"), d.must("BB_ADMIN_KEY"))
		}
		if resp, err := c.Get(u); err == nil {
			code = resp.StatusCode
			resp.Body.Close()
		}
		d.check("0", code == 200, "GET %s -> %d", u, code)
	}
	say("    note: KAS is deliberately reachable at %s (bypass probe); step 10 proves it is not usable", direct)

	tlsChecks(d, caFile)
	pkceChecks(d, authEP, tokEP, aliceP)

	d.step("D", "device binding (BBKD_DEVICE_BINDING=required): only an enrolled key that a tenant administrator approved gets a capability")
	dc := gwCapability(t, gw, tokenFor(alice, aliceKey), aliceKey, tenantA, assetA)
	d.check("D", dc.token == "" && strings.Contains(dc.String(), "DEVICE_NOT_ENROLLED"), "alice's key before enrollment -> %s", dc)
	devices := map[string]string{}
	for _, e := range []struct {
		u      login
		tenant string
	}{{alice, tenantA}, {bob, tenantA}, {carol, tenantB}} {
		out, err := d.helper(e.u, "enroll", "--tenant", e.tenant)
		var er struct{ Result, DeviceID, State string }
		_ = json.Unmarshal([]byte(out), &er) // Result, State
		er.DeviceID = jsonField(out, "device_id")
		d.check("D", err == nil && er.Result == "enrolled" && er.State == "pending", "bbhelper enroll %s -> %s", e.u.user, strings.TrimSpace(out))
		devices[e.u.user] = er.DeviceID
	}
	dc = gwCapability(t, gw, tokenFor(alice, aliceKey), aliceKey, tenantA, assetA)
	d.check("D", dc.token == "" && strings.Contains(dc.String(), "DEVICE_UNAPPROVED"), "enrolled but not approved -> %s", dc)
	{
		out, err := d.adminAs(bob, "device-state", "--tenant", tenantA, "--device", devices["alice"], "--state", "approved")
		d.check("D", err != nil && !strings.Contains(out, "result"), "bob (member, not an administrator) cannot approve -> %v", err)
	}
	for _, e := range []struct{ user, tenant string }{{"alice", tenantA}, {"bob", tenantA}, {"carol", tenantB}} {
		out, err := d.adminAs(dave, "device-state", "--tenant", e.tenant, "--device", devices[e.user], "--state", "approved")
		d.check("D", err == nil && strings.Contains(out, `"result":"change"`), "dave (tenant administrator) approves %s's device -> %s", e.user, out)
	}
	fresh, _ := dpop.NewKey()
	dc = gwCapability(t, gw, tokenFor(alice, fresh), fresh, tenantA, assetA)
	d.check("D", dc.token == "" && strings.Contains(dc.String(), "DEVICE_NOT_ENROLLED"), "alice with ANOTHER (unapproved) key -> %s", dc)
	dc = gwCapability(t, gw, tokenFor(alice, aliceKey), aliceKey, tenantA, assetA)
	d.check("D", dc.token != "", "alice's approved device key -> capability issued (%s)", dc)

	d.step("1", "generate synthetic PDF fixture")
	pdf := filepath.Join(d.dir, "fixture.pdf")
	if b, err := exec.Command(d.bin["bbent-fixture"], "--out", pdf).CombinedOutput(); err != nil {
		t.Fatalf("fixture: %v %s", err, b)
	}
	orig, _ := os.ReadFile(pdf)
	origSum := sum(orig)
	d.check("1", bytes.HasPrefix(orig, []byte("%PDF-1.4")) && bytes.HasSuffix(orig, []byte("%%EOF\n")), "fixture %d bytes, sha256=%s", len(orig), origSum)

	d.step("2-3", "encrypt with OpenTDF Go SDK v0.36.0 into a .blackbox container (profile bbx-tdf3-v1), asset bound in the policy")
	box := filepath.Join(d.dir, "fixture.pdf.blackbox")
	out, err := d.helper(alice, "protect", "--in", pdf, "--out", box, "--tenant", tenantA, "--asset-id", assetA, "--classification", "confidential")
	d.check("2", err == nil, "bbhelper protect (PKCE login) -> %s (err=%v)", strings.TrimSpace(out), err)
	st, _ := os.Stat(box)
	ents := readZip(t, box)
	var mf profile.Manifest
	_ = json.Unmarshal(ents["0.manifest.json"], &mf)
	pol, _ := base64.StdEncoding.DecodeString(mf.EncryptionInformation.Policy)
	say("    container %d bytes, entries=%d, KAO url=%s kid=%s type=%s", st.Size(), len(ents), mf.EncryptionInformation.KeyAccess[0].URL, mf.EncryptionInformation.KeyAccess[0].KID, mf.EncryptionInformation.KeyAccess[0].Type)
	say("    policy=%s", pol)
	d.check("3", !bytes.Contains(ents["0.payload"], []byte("SYN-PDF-0001")), "payload does not contain the plaintext marker")
	f, _ := os.Open(box)
	c, err := profile.ValidateContainer(f, st.Size(), allow)
	f.Close()
	d.check("3", err == nil && c.Tenant == tenantA && c.Asset == assetA && c.Classification == "confidential", "profile validator accepts it: tenant=%s asset=%s classification=%s mime=%s err=%v", c.Tenant, c.Asset, c.Classification, c.MimeType, err)
	f, _ = os.Open(box)
	_, err = profile.ValidateContainer(f, st.Size(), []string{"https://other-kas.invalid"})
	f.Close()
	d.check("3", err != nil, "profile validator rejects the same container when its KAS is not allowlisted: %v", err)
	boxB := filepath.Join(d.dir, "carol.pdf.blackbox")
	out, err = d.helper(carol, "protect", "--in", pdf, "--out", boxB, "--tenant", tenantB, "--asset-id", assetB, "--classification", "confidential")
	d.check("3", err == nil, "carol protects a tenant-B container for asset B -> %s (err=%v)", strings.TrimSpace(out), err)

	d.step("4", "authenticate alice via Keycloak (Auth Code + PKCE S256, loopback redirect, DPoP-bound)")
	at := tokenFor(alice, aliceKey)
	cl := claims(at)
	cnf, _ := cl["cnf"].(map[string]any)
	d.check("4", cl["sub"] == aliceSub && cnf["jkt"] != nil, "token iss=%v aud=%v azp=%v sub=alice cnf.jkt=%v", cl["iss"], cl["aud"], cl["azp"], cnf["jkt"] != nil)

	d.step("5", "request the key through the BLACKBOX gateway (control-plane decision bb.access_allowed) and get it")
	r := d.open(box, alice)
	d.check("5", r.Decision == "allow" && r.ContentB64 != "", "bbhelper open (SDK -> gateway -> control decision -> KAS rewrap) -> decision=%s mime=%s reason=%s", r.Decision, r.Mime, r.ReasonCode)
	rr := gwRewrap(t, gw, at, aliceKey, box)
	d.check("5", rr.permit && rr.keyLen > 0, "control: hand-built capability request + rewrap via gateway -> %s", rr)
	rr = rawRewrap(t, gw, at, aliceKey, box)
	d.check("5", rr.status == 401 && !rr.permit, "alice's IdP token (not a capability) on the gateway rewrap -> %s", rr)
	rr = rawRewrap(t, direct, tokenFor(alice, aliceKey), aliceKey, box)
	d.check("5", rr.status == 401 && !rr.permit, "control: SAME request sent directly to KAS while alice IS authorized -> %s", rr)

	d.step("6", "decrypt and compare SHA-256")
	plain, _ := base64.StdEncoding.DecodeString(r.ContentB64)
	d.check("6", sum(plain) == origSum, "decrypted %d bytes sha256=%s (original %s)", len(plain), sum(plain), origSum)

	d.step("E1", "wrong user: bob (member of tenant A, authenticated, no grant on the asset)")
	r = d.open(box, bob)
	d.check("E1", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "ACCESS_DENIED", "bob -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	d.step("E2", "wrong tenant: carol (member of tenant B only) opens a tenant A file")
	r = d.open(box, carol)
	d.check("E2", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "ACCESS_DENIED", "carol -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	d.step("E3", "foreign audience: alice token from client bb-dev-noaud (no bb-gateway audience)")
	r = d.open(box, login{"alice", aliceP, "bb-dev-noaud", authEP, tokEP})
	d.check("E3", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "AUTH_REQUIRED", "-> decision=%s reason=%s", r.Decision, r.ReasonCode)
	d.step("E4", "foreign issuer: alice from realm bb-other (same username/password, correct audience)")
	r = d.open(box, login{"alice", aliceP, "bb-dev-cli", otherAuth, otherTok})
	d.check("E4", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "AUTH_REQUIRED", "-> decision=%s reason=%s", r.Decision, r.ReasonCode)
	d.step("E5", "expired token: bb-dev-short (10 s lifetime), used after 17 s (10 s lifetime + 5 s gateway clock skew + margin)")
	sk := aliceKey // the short-lived token is bound to alice's approved device key
	stok := tokenFor(login{"alice", aliceP, "bb-dev-short", authEP, tokEP}, sk)
	sc := claims(stok)
	life, _ := sc["exp"].(float64)
	iat, _ := sc["iat"].(float64)
	d.check("E5", life-iat > 0 && life-iat <= 10, "short token lifetime exp-iat=%.0fs", life-iat)
	rr = gwRewrap(t, gw, stok, sk, box)
	d.check("E5", rr.permit, "fresh short-lived token via gateway (control) -> %s", rr)
	time.Sleep(17 * time.Second)
	rr = gwRewrap(t, gw, stok, sk, box)
	d.check("E5", rr.status == 401 && !rr.permit, "same token after expiry -> %s", rr)

	d.step("E6", "tampered containers")
	t1 := filepath.Join(d.dir, "tamper-kas-url.blackbox")
	rewriteZip(t, box, t1, "0.manifest.json", mutateManifest(func(m map[string]any) {
		m["encryptionInformation"].(map[string]any)["keyAccess"].([]any)[0].(map[string]any)["url"] = "https://attacker.invalid:18100"
	}))
	r = d.open(t1, alice)
	d.check("E6a", r.Decision == "deny" && r.ReasonCode == "UNSUPPORTED_FORMAT", "KAS URL swapped to a foreign host -> decision=%s reason=%s (rejected before any network call)", r.Decision, r.ReasonCode)
	t2 := filepath.Join(d.dir, "tamper-payload.blackbox")
	rewriteZip(t, box, t2, "0.payload", func(b []byte) []byte { c := bytes.Clone(b); c[len(c)/2] ^= 0x01; return c })
	r = d.open(t2, alice)
	d.check("E6b", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "INVALID_REQUEST", "one payload bit flipped -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	t4 := filepath.Join(d.dir, "tamper-truncated.blackbox")
	full, _ := os.ReadFile(box)
	_ = os.WriteFile(t4, full[:len(full)-200], 0o600)
	r = d.open(t4, alice)
	d.check("E6d", r.Decision == "deny" && r.ReasonCode == "UNSUPPORTED_FORMAT", "truncated container -> decision=%s reason=%s", r.Decision, r.ReasonCode)

	d.step("I", "tenant isolation: policy-binding tampering across tenants (attacker carol: tenant B, grant on asset B only)")
	ct := tokenFor(carol, carolKey)
	i1 := filepath.Join(d.dir, "iso-asset-only.blackbox")
	rewritePolicy(t, box, i1, assetA, assetB)
	rr = gwRewrap(t, gw, ct, carolKey, i1)
	d.check("I1", rr.status == 403 && !rr.permit, "A-container, policy asset rewritten A->B (tenant still A): carol has no membership in tenant A -> %s", rr)
	i2 := filepath.Join(d.dir, "iso-tenant-only.blackbox")
	rewritePolicy(t, box, i2, tenantA, tenantB)
	rr = gwRewrap(t, gw, ct, carolKey, i2)
	d.check("I2", rr.status == 403 && !rr.permit, "A-container, policy tenant rewritten A->B (asset still A): asset A is invisible in tenant B scope (RLS) -> %s", rr)
	i3 := filepath.Join(d.dir, "iso-both.blackbox")
	rewritePolicy(t, box, i3, tenantA, tenantB, assetA, assetB)
	rr = gwRewrap(t, gw, ct, carolKey, i3)
	d.check("I3", rr.status == 200 && !rr.permit && rr.keyLen == 0, "A-container, policy rewritten to (tenant B, asset B): gateway ALLOWS (carol is granted B), KAS policy binding refuses -> %s", rr)
	r = d.open(i3, carol)
	d.check("I3", r.Decision == "deny" && r.ContentB64 == "", "same container via bbhelper -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	rr = gwRewrap(t, gw, tokenFor(alice, aliceKey), aliceKey, box, boxB)
	d.check("I4", rr.status == 403 && !rr.permit, "one rewrap request carrying an A policy AND a B policy (alice) -> gateway refuses -> %s", rr)
	cc := gwCapability(t, gw, ct, carolKey, tenantB, assetB)
	rr = rawRewrap(t, gw, cc.token, carolKey, box)
	d.check("I6", cc.token != "" && rr.status == 403 && !rr.permit, "carol's valid capability for (tenant B, asset B) used on alice's (A, A) container -> gateway refuses -> %s", rr)
	r = d.open(boxB, alice)
	d.check("I5", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "ACCESS_DENIED", "alice opens carol's tenant-B container -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	r = d.open(boxB, carol)
	d.check("I5", r.Decision == "allow" && r.ContentB64 != "", "control: carol opens her own tenant-B container -> decision=%s", r.Decision)

	attackerKey, _ := dpop.NewKey()
	atk := &attacker{t: t, ctl: control, c: mtlsClient(t, caFile, d.must("BB_GATEWAY_CLIENT_CERT"), d.must("BB_GATEWAY_CLIENT_KEY")), key: attackerKey, kas: direct}
	idpIss, _ := cl["iss"].(string)
	compromisedGateway(d, atk, gw, idpIss, aliceSub, tenantA, assetA, tenantB, assetB, box,
		tokenFor(alice, aliceKey), aliceKey, tokenFor(bob, bobKey), bobKey, stok, sk)

	d.step("U", "fail closed when the control-plane DB is not reconciled with the revocation ledger")
	early := gwCapability(t, gw, tokenFor(alice, aliceKey), aliceKey, tenantA, assetA)
	d.check("U", early.token != "", "control: capability obtained while reconciled -> %s", early)
	docker(t, "stop", "-t", "2", d.must("BB_ENT_NAME")+"-reconciler")
	say("    reconciler stopped; waiting 13 s (> authz_state.max_staleness = 10 s)")
	time.Sleep(13 * time.Second)
	r = d.open(box, alice)
	d.check("U", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "DEPENDENCY_UNAVAILABLE", "alice (granted) while unreconciled -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	rr = gwRewrap(t, gw, tokenFor(alice, aliceKey), aliceKey, box)
	d.check("U", rr.status == 503 && !rr.permit, "hand-built capability request via gateway while unreconciled -> %s", rr)
	rr = rawRewrap(t, gw, early.token, aliceKey, box)
	d.check("U", rr.status == 503 && !rr.permit, "capability obtained BEFORE, used while unreconciled -> gateway execution-time re-check fails closed -> %s", rr)
	docker(t, "start", d.must("BB_ENT_NAME")+"-reconciler")
	ok := false
	for range 20 {
		time.Sleep(time.Second)
		if rr = gwRewrap(t, gw, tokenFor(alice, aliceKey), aliceKey, box); rr.permit {
			ok = true
			break
		}
	}
	d.check("U", ok, "after the reconciler is back, key release resumes -> %s", rr)

	// Backup of BOTH control-plane databases BEFORE the revocation (step R restores it).
	stackDB := d.must("BB_ENT_NAME") + "-db"
	superSQL(t, stackDB, `ALTER DATABASE blackbox ALLOW_CONNECTIONS false;
ALTER DATABASE bb_ledger ALLOW_CONNECTIONS false;
SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname IN ('blackbox','bb_ledger') AND pid <> pg_backend_pid();
CREATE DATABASE blackbox_bk TEMPLATE blackbox;
CREATE DATABASE bb_ledger_bk TEMPLATE bb_ledger;
ALTER DATABASE blackbox ALLOW_CONNECTIONS true;
ALTER DATABASE bb_ledger ALLOW_CONNECTIONS true;`)
	say("    backup of both databases (main + ledger) taken before the revocation")
	waitReconciled := func() {
		for range 30 {
			if c := gwCapability(t, gw, tokenFor(alice, aliceKey), aliceKey, tenantA, assetA); c.token != "" {
				return
			}
			time.Sleep(time.Second)
		}
		t.Fatal("decisions did not resume after the backup")
	}
	waitReconciled()

	pre := gwCapability(t, gw, tokenFor(alice, aliceKey), aliceKey, tenantA, assetA)
	d.step("7", "revoke alice's grant on asset A: control plane db.Lifecycle.RevokeGrant (revocation ledger)")
	d.check("7", strings.Contains(d.admin("revoke", "--tenant", tenantA, "--grant", grantAliceA), `"result":"change"`), "bbent-admin revoke (mTLS bb-ent-admin) -> ledgered change")
	d.check("7", strings.Contains(d.admin("revoke", "--tenant", tenantA, "--grant", grantAliceA), `"result":"noop"`), "second revoke is idempotent -> noop")

	d.step("8-9", "alice requests the key again -> must be denied")
	r = d.open(box, alice)
	d.check("9", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "ACCESS_REVOKED", "bbhelper open after revocation -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	rr = gwRewrap(t, gw, tokenFor(alice, aliceKey), aliceKey, box)
	d.check("9", rr.status == 403 && !rr.permit, "hand-built capability request via gateway after revocation -> %s", rr)
	rr = rawRewrap(t, gw, pre.token, aliceKey, box)
	d.check("9", pre.token != "" && rr.status == 403 && !rr.permit, "capability obtained BEFORE revocation, used after -> gateway execution-time re-check denies -> %s", rr)
	say("    residual: KAS itself honours an unexpired capability (<= 60 s); only the gateway re-check closes that window (see ADR-0011)")
	compromisedGatewayRevoked(d, atk, gw, tenantA, assetA, tokenFor(alice, aliceKey), aliceKey)
	say("    note: revocation stops FUTURE releases only; the DEK share alice already received is not recalled")

	d.step("10", "direct KAS access bypassing the gateway cannot release the key")
	rr = rawRewrap(t, direct, tokenFor(alice, aliceKey), aliceKey, box)
	d.check("10a", rr.status == 401 && !rr.permit, "valid Keycloak token + valid DPoP proof + valid SRT straight to KAS -> %s", rr)
	ak, _ := dpop.NewKey()
	atp, _ := dpop.Thumbprint(ak)
	signer, _ := dpop.NewKey()
	_ = signer.Set(jwk.KeyIDKey, "forged")
	now := time.Now()
	ft, _ := jwt.NewBuilder().Issuer(d.must("BB_CAP_ISSUER")).Audience([]string{"bb-kas"}).Subject(aliceSub).IssuedAt(now).Expiration(now.Add(time.Minute)).
		Claim("cnf", map[string]any{"jkt": atp}).Claim("bb_tenant", tenantA).Claim("bb_asset", assetA).Claim("bb_clearance", "restricted").
		Claim("realm_access", map[string]any{"roles": []string{"opentdf-standard"}}).Build()
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.TypeKey, "at+jwt")
	forged, _ := jwt.Sign(ft, jwt.WithKey(jwa.ES256, signer, jws.WithProtectedHeaders(hdr)))
	rr = rawRewrap(t, direct, string(forged), ak, box)
	d.check("10b", rr.status == 401 && !rr.permit, "forged token claiming iss=control capability issuer (attacker-signed) straight to KAS -> %s", rr)
	rr = rawRewrap(t, gw, string(forged), ak, box)
	d.check("10c", rr.status == 401 && !rr.permit, "same forged token presented to the gateway -> %s", rr)

	c10 := gwCapability(t, gw, tokenFor(carol, carolKey), carolKey, tenantB, assetB)
	rr = rawRewrap(t, direct, c10.token, carolKey, boxB)
	d.check("10d", rr.permit, "DOCUMENTED PROPERTY CHANGE (ADR-0011): carol's own valid capability, her own key, straight to KAS -> %s (KAS enforces the capability; the gateway is a pre-filter)", rr)

	d.step("R", "joint DB+ledger rollback: both databases restored to the backup taken BEFORE the revocation -> DENY at the KAS decision (rollback anchor, LOCAL RustFS WORM + DEV signer)")
	revSeq := strings.TrimSpace(superSQL(t, stackDB, `\c bb_ledger
SELECT max(seq) FROM entries;`))
	recon := d.must("BB_ENT_NAME") + "-reconciler"
	anchored := false
	for range 30 {
		if checkpointAt(t, recon) >= atoi(revSeq) {
			anchored = true
			break
		}
		time.Sleep(time.Second)
	}
	d.check("R", anchored, "revocation (ledger seq %s) is covered by a signed checkpoint in WORM (reconciler log 'checkpoint written')", revSeq)
	superSQL(t, stackDB, `ALTER DATABASE blackbox ALLOW_CONNECTIONS false;
ALTER DATABASE bb_ledger ALLOW_CONNECTIONS false;
ALTER DATABASE blackbox_bk ALLOW_CONNECTIONS false;
ALTER DATABASE bb_ledger_bk ALLOW_CONNECTIONS false;
SELECT count(pg_terminate_backend(pid)) FROM pg_stat_activity WHERE datname IN ('blackbox','bb_ledger','blackbox_bk','bb_ledger_bk') AND pid <> pg_backend_pid();
ALTER DATABASE blackbox RENAME TO blackbox_rolled;
ALTER DATABASE bb_ledger RENAME TO bb_ledger_rolled;
ALTER DATABASE blackbox_bk RENAME TO blackbox;
ALTER DATABASE bb_ledger_bk RENAME TO bb_ledger;
ALTER DATABASE blackbox ALLOW_CONNECTIONS true;
ALTER DATABASE bb_ledger ALLOW_CONNECTIONS true;`)
	head := strings.TrimSpace(superSQL(t, stackDB, `\c bb_ledger
SELECT max(seq) FROM entries;`))
	say("    both databases restored: ledger head now %s (< anchored %s); the restore is internally consistent", head, revSeq)
	d.check("R", atoi(head) < atoi(revSeq), "setup: the restored ledger predates the revocation")
	time.Sleep(6 * time.Second) // > reconcile interval (2 s) + anchor refresh (1 s)
	r = d.open(box, alice)
	d.check("R", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "DEPENDENCY_UNAVAILABLE", "alice (revoked after the backup) after the joint restore -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	rr = gwRewrap(t, gw, tokenFor(alice, aliceKey), aliceKey, box)
	d.check("R", rr.status == 503 && !rr.permit, "hand-built capability request via gateway after the joint restore -> %s", rr)
	recLog := dockerLogs(t, recon)
	d.check("R", strings.Contains(recLog, "reconcile failed") && strings.Contains(recLog, "rollback detected"), "reconciler refuses to reconcile the restored databases (rollback detected)")
	d.check("R", strings.Contains(recLog, "checkpoint write failed") && strings.Contains(recLog, "ledger is behind or diverges"), "checkpoint writer refuses to sign the rolled-back ledger")
	say("    without the anchor this restore would ALLOW alice again (DATA-04 known limitation; see TestAnchorWiring control case)")
	// The restoring operator also controls the main DB: stop the reconciler and mark the
	// restored database as freshly reconciled (triggers bypassed as superuser). DATA-04 then
	// answers "ready"; only the decision-time anchor check in bbkasdecide serve stands.
	docker(t, "stop", "-t", "2", recon)
	superSQL(t, stackDB, `\c blackbox
SET session_replication_role = replica;
UPDATE bb.authz_state SET reconciled_at = now(), max_staleness = interval '1 hour', fingerprint = bb.db_fingerprint() WHERE id = 1;`)
	r = d.open(box, alice)
	d.check("R", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "DEPENDENCY_UNAVAILABLE", "same, with bb.authz_state forged as freshly reconciled (reconciler stopped) -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	ctlLog := dockerLogs(t, d.must("BB_ENT_NAME")+"-control")
	d.check("R", strings.Contains(ctlLog, "rollback detected"), "control decision log names the rollback anchor (checkpoint: ... rollback detected): the decision-time check denies on its own")

	say("\nALL STEPS PASSED (0, T, P, 1-10, E1-E6, I1-I6, G0-G8, U, R). Evidence level claimed: INTEGRATION_TESTED (dev stack, not production).")
}

// jsonField returns a top-level string field of a JSON object ("" if absent).
func jsonField(raw, k string) string {
	var m map[string]any
	_ = json.Unmarshal([]byte(raw), &m)
	v, _ := m[k].(string)
	return v
}
