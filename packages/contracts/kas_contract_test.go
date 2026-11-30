package contracts

import (
	"context"
	"os"
	"regexp"
	"slices"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

// The key-release contract (kas-openapi.yaml) and the code that produces the reasons must agree:
// every reason bbkasdecide can answer is in KeyReleaseReason, every code the helper or viewer can
// show is in DesktopReasonCode, and every desktop code has its own denial-screen copy (or is one
// of the codes deliberately shown with the generic text).
func TestKeyReleaseContract(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile("kas-openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatalf("kas-openapi.yaml invalid: %v", err)
	}
	for _, p := range []string{
		"/v1/kas/capability", "/v1/kas/recheck", "/v1/kas/admin-token", "/v1/admin/grants/revoke",
		"/v1/devices/enroll", "/v1/admin/devices/{tenant}/{device}/state/{state}", "/v1/admin/devices/{tenant}",
		"/bb/v1/device-enroll/{tenant}", "/bb/v1/kas-capability/{tenant}/{asset}",
	} {
		if doc.Paths.Find(p) == nil {
			t.Errorf("path %s missing", p)
		}
	}
	enum := func(name string) []string {
		var out []string
		for _, v := range doc.Components.Schemas[name].Value.Enum {
			out = append(out, v.(string))
		}
		return out
	}
	kas, desk := enum("KeyReleaseReason"), enum("DesktopReasonCode")
	// The directive's codes are present.
	for _, c := range []string{"DEVICE_NOT_ENROLLED", "DEVICE_UNAPPROVED", "DEVICE_REVOKED", "ACCESS_REVOKED", "POLICY_EXPIRED"} {
		if !slices.Contains(kas, c) || !slices.Contains(desk, c) {
			t.Errorf("%s missing from KeyReleaseReason or DesktopReasonCode", c)
		}
	}
	for _, c := range []string{"OFFLINE", "SESSION_EXPIRED"} {
		if slices.Contains(kas, c) || !slices.Contains(desk, c) {
			t.Errorf("%s must be a client-only desktop code", c)
		}
	}

	read := func(p string) string {
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}
	codes := func(src string, re *regexp.Regexp) []string {
		var out []string
		for _, m := range re.FindAllStringSubmatch(src, -1) {
			out = append(out, m[1])
		}
		return out
	}
	// bbkasdecide: every registered route is in the contract with its method.
	ctl := read("../../services/control/cmd/bbkasdecide/main.go")
	routes := regexp.MustCompile(`HandleFunc\("(GET|POST) (/v1/[^"]+)"`).FindAllStringSubmatch(ctl, -1)
	if len(routes) < 8 {
		t.Fatalf("route scanner found %d routes", len(routes))
	}
	for _, r := range routes {
		item := doc.Paths.Find(r[2])
		if item == nil || item.GetOperation(r[1]) == nil {
			t.Errorf("bbkasdecide serves %s %s, not in kas-openapi.yaml", r[1], r[2])
		}
	}
	// bbkasdecide: literal reasons and the codes returned by deviceReason / DenyReason.
	emitted := append(codes(ctl, regexp.MustCompile(`"reason": "([A-Z_]+)"`)), codes(ctl, regexp.MustCompile(`return "([A-Z][A-Z_]+)"`))...)
	if len(emitted) < 8 {
		t.Fatalf("scanner found too few reasons: %v", emitted)
	}
	for _, c := range emitted {
		if !slices.Contains(kas, c) {
			t.Errorf("bbkasdecide emits %s, not in KeyReleaseReason", c)
		}
	}
	// Helper codes (errs.go constants + the enroll-only DEVICE_LIMIT) and viewer constants.
	helper := codes(read("../../services/bbhelper/internal/errs/errs.go"), regexp.MustCompile(`= "([A-Z_]+)"`))
	helper = append(helper, codes(read("../../services/bbhelper/enroll.go"), regexp.MustCompile(`"([A-Z]+_[A-Z_]+)"`))...)
	viewer := codes(read("../../apps/desktop/src-tauri/src/helper.rs"), regexp.MustCompile(`pub const [A-Z_]+: &str = "([A-Z_]+)"`))
	viewer = append(viewer, codes(read("../../apps/desktop/src-tauri/src/lib.rs"), regexp.MustCompile(`pub const INVALID_PATH: &str = "([A-Z_]+)"`))...)
	if !slices.Contains(viewer, "SESSION_EXPIRED") || !slices.Contains(viewer, "INVALID_PATH") || !slices.Contains(helper, "OFFLINE") {
		t.Fatalf("scanner missed codes: helper %v viewer %v", helper, viewer)
	}
	for _, c := range append(helper, viewer...) {
		if c != "BB_LOGIN_NONCE" && !slices.Contains(desk, c) {
			t.Errorf("desktop produces %s, not in DesktopReasonCode", c)
		}
	}
	// Every desktop code has its own copy, except the two shown with the generic text.
	ui := read("../../apps/desktop/src/reasons.ts")
	for _, c := range desk {
		if c == "INVALID_REQUEST" || c == "INTERNAL" {
			continue
		}
		if !regexp.MustCompile(`(?m)^  ` + c + `: \{`).MatchString(ui) {
			t.Errorf("%s has no denial-screen copy in reasons.ts", c)
		}
	}
}
