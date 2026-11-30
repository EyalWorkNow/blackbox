//go:build ent

package enttest

// TestAdversarialStorageAndOutage (verify/adversarial-matrix; docs/security/adversarial-matrix.md)
// runs against the REAL dev stack (infra/dev/opentdf/up.sh), like TestEnterpriseDemo, and needs
// alice's grant on asset A to be active (run it on a fresh stack, before the demo revokes it):
//   S  compromised object storage: the attacker can rewrite stored containers (reorder or drop
//      segments, swap manifests, change unsigned manifest fields, serve an older version);
//   K  unavailable key service: the OpenTDF platform (KAS) container is stopped;
//   A  unavailable authorization service: the control plane (capability authority, re-check)
//      container is stopped.
// Every case prints its observed result; RESIDUAL lines are behaviours the matrix records as
// residual risk, asserted so that a change is noticed.

import (
	"bytes"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/audit"
)

// segments returns the encrypted segment sizes recorded in a container's manifest.
func segments(t *testing.T, box string) []int {
	var m struct {
		EncryptionInformation struct {
			IntegrityInformation struct {
				Segments []struct {
					EncryptedSegmentSize int `json:"encryptedSegmentSize"`
				} `json:"segments"`
			} `json:"integrityInformation"`
		} `json:"encryptionInformation"`
	}
	if err := json.Unmarshal(readZip(t, box)["0.manifest.json"], &m); err != nil {
		t.Fatal(err)
	}
	var out []int
	for _, s := range m.EncryptionInformation.IntegrityInformation.Segments {
		out = append(out, s.EncryptedSegmentSize)
	}
	return out
}

// writeBox writes a container with the given manifest and payload bytes.
func writeBox(t *testing.T, src, dst string, manifest, payload []byte) {
	rewriteZip(t, src, dst, "0.manifest.json", func([]byte) []byte { return manifest })
	rewriteZip(t, dst, dst, "0.payload", func([]byte) []byte { return payload })
}

func (d *demo) waitOpen(box string, u login, want string, limit time.Duration) (openRes, time.Duration) {
	start := time.Now()
	var r openRes
	for time.Since(start) < limit {
		if r = d.open(box, u); r.Decision == want {
			break
		}
		time.Sleep(3 * time.Second)
	}
	return r, time.Since(start)
}

func TestAdversarialStorageAndOutage(t *testing.T) {
	d := &demo{t: t, dir: t.TempDir()}
	authEP, tokEP := d.must("BB_AUTH_ENDPOINT"), d.must("BB_TOKEN_ENDPOINT")
	tenantA, assetA := d.must("BB_TENANT_A"), d.must("BB_ASSET_A")
	name := d.must("BB_ENT_NAME")
	alice := login{"alice", d.must("BB_ALICE_PASSWORD"), "bb-dev-cli", authEP, tokEP}
	d.build()

	d.step("S0", "fixtures: two versions of asset A (5 MiB each, several segments) protected by alice")
	mk := func(nm string) (string, []byte) {
		b := make([]byte, 5<<20)
		_, _ = rand.Read(b)
		copy(b, "%PDF-1.4\n")
		p := filepath.Join(d.dir, nm)
		if err := os.WriteFile(p, b, 0o600); err != nil {
			t.Fatal(err)
		}
		return p, b
	}
	in1, plain1 := mk("v1.pdf")
	in2, plain2 := mk("v2.pdf")
	v1, v2 := filepath.Join(d.dir, "v1.blackbox"), filepath.Join(d.dir, "v2.blackbox")
	ver1, ver2 := audit.NewUUID(), audit.NewUUID()
	for _, c := range [][3]string{{in1, v1, ver1}, {in2, v2, ver2}} {
		out, err := d.helper(alice, "protect", "--in", c[0], "--out", c[1], "--tenant", tenantA, "--asset-id", assetA, "--version-id", c[2], "--classification", "confidential")
		d.check("S0", err == nil, "protect %s -> %s (err=%v)", filepath.Base(c[1]), strings.TrimSpace(out), err)
	}
	segs := segments(t, v2)
	d.check("S0", len(segs) >= 2, "v2 has %d encrypted segments %v", len(segs), segs)
	r := d.open(v2, alice)
	got, _ := base64.StdEncoding.DecodeString(r.ContentB64)
	d.check("S0", r.Decision == "allow" && sum(got) == sum(plain2), "control: alice opens the untouched v2 -> decision=%s sha256 match=%v", r.Decision, sum(got) == sum(plain2))

	ents := readZip(t, v2)
	man, pay := ents["0.manifest.json"], ents["0.payload"]

	d.step("S", "compromised object storage rewrites stored ciphertext/manifests (no keys)")
	// S1: segments 0 and 1 swapped in the payload AND in the manifest's segment table.
	{
		a, b := segs[0], segs[1]
		swapped := append(append(append([]byte{}, pay[a:a+b]...), pay[:a]...), pay[a+b:]...)
		m := map[string]any{}
		_ = json.Unmarshal(man, &m)
		ii := m["encryptionInformation"].(map[string]any)["integrityInformation"].(map[string]any)
		sl := ii["segments"].([]any)
		sl[0], sl[1] = sl[1], sl[0]
		mb, _ := json.Marshal(m)
		p := filepath.Join(d.dir, "s1.blackbox")
		writeBox(t, v2, p, mb, swapped)
		r = d.open(p, alice)
		d.check("S1", r.Decision == "deny" && r.ContentB64 == "", "segments 0<->1 reordered (payload + segment table) -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	}
	// S2: last segment dropped from payload and manifest.
	{
		last := segs[len(segs)-1]
		m := map[string]any{}
		_ = json.Unmarshal(man, &m)
		ii := m["encryptionInformation"].(map[string]any)["integrityInformation"].(map[string]any)
		sl := ii["segments"].([]any)
		ii["segments"] = sl[:len(sl)-1]
		mb, _ := json.Marshal(m)
		p := filepath.Join(d.dir, "s2.blackbox")
		writeBox(t, v2, p, mb, pay[:len(pay)-last])
		r = d.open(p, alice)
		d.check("S2", r.Decision == "deny" && r.ContentB64 == "", "last segment dropped (payload + segment table) -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	}
	// S3: v1's manifest (its wrapped key) with v2's payload.
	{
		p := filepath.Join(d.dir, "s3.blackbox")
		writeBox(t, v2, p, readZip(t, v1)["0.manifest.json"], pay)
		r = d.open(p, alice)
		d.check("S3", r.Decision == "deny" && r.ContentB64 == "", "manifest of v1 spliced onto payload of v2 (same asset, alice granted) -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	}
	// S4: one bit of one segment's recorded hash.
	{
		m := map[string]any{}
		_ = json.Unmarshal(man, &m)
		sl := m["encryptionInformation"].(map[string]any)["integrityInformation"].(map[string]any)["segments"].([]any)
		h, _ := base64.StdEncoding.DecodeString(sl[0].(map[string]any)["hash"].(string))
		h[0] ^= 1
		sl[0].(map[string]any)["hash"] = base64.StdEncoding.EncodeToString(h)
		mb, _ := json.Marshal(m)
		p := filepath.Join(d.dir, "s4.blackbox")
		writeBox(t, v2, p, mb, pay)
		r = d.open(p, alice)
		d.check("S4", r.Decision == "deny" && r.ContentB64 == "", "segment hash in the manifest edited -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	}
	// S5: the bbx-meta assertion's version id rewritten (assertion bound to the payload key?).
	{
		p := filepath.Join(d.dir, "s5.blackbox")
		rewriteZip(t, v2, p, "0.manifest.json", mutateManifest(func(m map[string]any) {
			for _, a := range m["assertions"].([]any) {
				st := a.(map[string]any)["statement"].(map[string]any)
				st["value"] = strings.ReplaceAll(st["value"].(string), ver2, ver1)
			}
		}))
		r = d.open(p, alice)
		d.check("S5", r.Decision == "deny" && r.ContentB64 == "", "bbx-meta assertion version_id v2->v1 -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	}
	// S6 RESIDUAL: payload.mimeType is outside every integrity check of TDF3.
	{
		p := filepath.Join(d.dir, "s6.blackbox")
		rewriteZip(t, v2, p, "0.manifest.json", mutateManifest(func(m map[string]any) {
			m["payload"].(map[string]any)["mimeType"] = "text/html"
		}))
		r = d.open(p, alice)
		d.check("S6", r.Decision == "allow" && r.Mime == "text/html", "RESIDUAL (asserted): payload.mimeType application/pdf -> text/html is NOT detected -> decision=%s mime=%s", r.Decision, r.Mime)
	}
	// S7 RESIDUAL: storage serves the OLDER version v1 when v2 is current.
	{
		r = d.open(v1, alice)
		got, _ := base64.StdEncoding.DecodeString(r.ContentB64)
		d.check("S7", r.Decision == "allow" && sum(got) == sum(plain1), "RESIDUAL (asserted): stale version v1 served instead of v2 is opened (key release binds tenant+asset, not version) -> decision=%s plaintext=v1:%v", r.Decision, sum(got) == sum(plain1))
	}
	// S8: payload entry recompressed as a deflate bomb is still bounded (64 MiB inline limit).
	{
		p := filepath.Join(d.dir, "s8.blackbox")
		big := bytes.Repeat([]byte{0}, 80<<20)
		rewriteZip(t, v2, p, "0.payload", func([]byte) []byte { return big })
		r = d.open(p, alice)
		d.check("S8", r.Decision == "deny" && r.ContentB64 == "", "payload replaced by 80 MiB of zeros -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	}

	d.step("K", "unavailable key service: OpenTDF platform (KAS) container stopped")
	docker(t, "stop", "-t", "2", name+"-platform")
	r = d.open(v2, alice)
	d.check("K1", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "DEPENDENCY_UNAVAILABLE", "KAS down -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	docker(t, "start", name+"-platform")
	r, took := d.waitOpen(v2, alice, "allow", 4*time.Minute)
	d.check("K2", r.Decision == "allow", "KAS restarted -> key release resumes after %s (decision=%s reason=%s)", took.Round(time.Second), r.Decision, r.ReasonCode)

	d.step("A", "unavailable authorization service: control plane (capability authority + re-check) stopped")
	docker(t, "stop", "-t", "2", name+"-control")
	r = d.open(v2, alice)
	d.check("A1", r.Decision == "deny" && r.ContentB64 == "" && r.ReasonCode == "DEPENDENCY_UNAVAILABLE", "control plane down -> decision=%s reason=%s", r.Decision, r.ReasonCode)
	docker(t, "start", name+"-control")
	r, took = d.waitOpen(v2, alice, "allow", 4*time.Minute)
	d.check("A2", r.Decision == "allow", "control plane restarted (new capability signing key) -> key release resumes after %s (decision=%s reason=%s)", took.Round(time.Second), r.Decision, r.ReasonCode)

	say("\nADVERSARIAL STEPS PASSED (S0-S8, K1-K2, A1-A2) at " + strconv.FormatInt(time.Now().Unix(), 10))
}
