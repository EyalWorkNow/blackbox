package profile

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

const tenant = "a1a1a1a1-0000-4000-8000-00000000000a"

func policyB64(attrs ...string) string {
	var da []map[string]string
	for _, a := range attrs {
		da = append(da, map[string]string{"attribute": a})
	}
	b, _ := json.Marshal(map[string]any{"uuid": "x", "body": map[string]any{"dataAttributes": da, "dissem": []string{}}})
	return base64.StdEncoding.EncodeToString(b)
}

func manifest(mut func(m map[string]any)) []byte {
	m := map[string]any{
		"encryptionInformation": map[string]any{
			"type":      "split",
			"policy":    policyB64(TenantFQN(tenant), AssetFQN(tenant), ClassificationFQN("confidential")),
			"keyAccess": []any{map[string]any{"type": "wrapped", "url": "http://kas.test", "protocol": "kas", "kid": "r1"}},
		},
		"payload":    map[string]any{"type": "reference", "url": "0.payload", "protocol": "zip", "mimeType": "application/pdf", "isEncrypted": true},
		"assertions": []any{map[string]any{"id": MetaAssertionID, "statement": map[string]any{"format": "json", "value": `{"profile":"bbx-tdf3-v1","asset_id":"` + tenant + `","version_id":"` + tenant + `"}`}}},
	}
	if mut != nil {
		mut(m)
	}
	b, _ := json.Marshal(m)
	return b
}

func container(entries map[string][]byte, order ...string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, n := range order {
		w, _ := zw.Create(n)
		_, _ = w.Write(entries[n])
	}
	_ = zw.Close()
	return buf.Bytes()
}

func validate(b []byte) error {
	_, err := ValidateContainer(bytes.NewReader(b), int64(len(b)), []string{"http://kas.test"})
	return err
}

func ei(m map[string]any) map[string]any { return m["encryptionInformation"].(map[string]any) }
func kao(m map[string]any) map[string]any {
	return ei(m)["keyAccess"].([]any)[0].(map[string]any)
}

func TestValidateContainer(t *testing.T) {
	good := container(map[string][]byte{"0.manifest.json": manifest(nil), "0.payload": []byte("ct")}, "0.manifest.json", "0.payload")
	if err := validate(good); err != nil {
		t.Fatalf("valid container rejected: %v", err)
	}
	bad := map[string][]byte{
		"not zip":           []byte("PK garbage"),
		"truncated":         good[:len(good)-10],
		"extra entry":       container(map[string][]byte{"0.manifest.json": manifest(nil), "0.payload": nil, "evil": nil}, "0.manifest.json", "0.payload", "evil"),
		"no payload":        container(map[string][]byte{"0.manifest.json": manifest(nil)}, "0.manifest.json"),
		"foreign KAS":       container(map[string][]byte{"0.manifest.json": manifest(func(m map[string]any) { kao(m)["url"] = "https://evil.invalid" }), "0.payload": nil}, "0.manifest.json", "0.payload"),
		"two KAOs":          container(map[string][]byte{"0.manifest.json": manifest(func(m map[string]any) { ei(m)["keyAccess"] = []any{kao(m), kao(m)} }), "0.payload": nil}, "0.manifest.json", "0.payload"),
		"split KAO":         container(map[string][]byte{"0.manifest.json": manifest(func(m map[string]any) { kao(m)["sid"] = "s1" }), "0.payload": nil}, "0.manifest.json", "0.payload"),
		"no attributes":     container(map[string][]byte{"0.manifest.json": manifest(func(m map[string]any) { ei(m)["policy"] = policyB64() }), "0.payload": nil}, "0.manifest.json", "0.payload"),
		"no tenant":         container(map[string][]byte{"0.manifest.json": manifest(func(m map[string]any) { ei(m)["policy"] = policyB64(ClassificationFQN("public")) }), "0.payload": nil}, "0.manifest.json", "0.payload"),
		"foreign attribute": container(map[string][]byte{"0.manifest.json": manifest(func(m map[string]any) { ei(m)["policy"] = policyB64(TenantFQN(tenant), "https://x/attr/a/value/b") }), "0.payload": nil}, "0.manifest.json", "0.payload"),
		"missing meta":      container(map[string][]byte{"0.manifest.json": manifest(func(m map[string]any) { m["assertions"] = []any{} }), "0.payload": nil}, "0.manifest.json", "0.payload"),
		"external payload":  container(map[string][]byte{"0.manifest.json": manifest(func(m map[string]any) { m["payload"].(map[string]any)["url"] = "https://evil.invalid/p" }), "0.payload": nil}, "0.manifest.json", "0.payload"),
		"no asset":          container(map[string][]byte{"0.manifest.json": manifest(func(m map[string]any) { ei(m)["policy"] = policyB64(TenantFQN(tenant)) }), "0.payload": nil}, "0.manifest.json", "0.payload"),
		"two assets": container(map[string][]byte{"0.manifest.json": manifest(func(m map[string]any) {
			ei(m)["policy"] = policyB64(TenantFQN(tenant), AssetFQN(tenant), AssetFQN(tenant))
		}), "0.payload": nil}, "0.manifest.json", "0.payload"),
		"meta asset differs": container(map[string][]byte{"0.manifest.json": manifest(func(m map[string]any) {
			ei(m)["policy"] = policyB64(TenantFQN(tenant), AssetFQN("b2b2b2b2-0000-4000-8000-00000000000b"))
		}), "0.payload": nil}, "0.manifest.json", "0.payload"),
		"oversized manifest": container(map[string][]byte{"0.manifest.json": []byte(strings.Repeat(" ", MaxManifestBytes+1)), "0.payload": nil}, "0.manifest.json", "0.payload"),
	}
	for name, b := range bad {
		err := validate(b)
		if err == nil || !(errors.Is(err, ErrFormat) || errors.Is(err, ErrPolicy)) {
			t.Errorf("%s: got %v, want ErrFormat/ErrPolicy", name, err)
		}
	}
}
