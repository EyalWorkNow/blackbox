package config

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestSafety(t *testing.T) {
	dir := t.TempDir()
	tight := filepath.Join(dir, "tight")
	loose := filepath.Join(dir, "loose")
	_ = os.WriteFile(tight, []byte("x"), 0o600)
	_ = os.WriteFile(loose, []byte("x"), 0o644)
	vf := "postgres://u@db.example/x?sslmode=verify-full"
	cases := []struct {
		name string
		env  map[string]string
		want string // "" = ok
	}{
		{"empty prod env", map[string]string{"BLACKBOX_ENV": "prod"}, ""},
		{"prod verify-full DSNs", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_PG_OWNER_DSN": vf, "BLACKBOX_AUDIT_DSN": vf}, ""},
		{"duplicate sslmode bypass", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_PG_OWNER_DSN": vf + "&sslmode=disable"}, "BLACKBOX_PG_OWNER_DSN"},
		{"key=value application_name bypass", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_LEDGER_READER_DSN": "host=db.example application_name=sslmode=verify-full"}, "BLACKBOX_LEDGER_READER_DSN"},
		{"audit DSN plaintext", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_AUDIT_DSN": "postgres://u@db/x?sslmode=require"}, "BLACKBOX_AUDIT_DSN"},
		{"unset env is strict", map[string]string{"BLACKBOX_PG_OWNER_DSN": "postgres://u@db/x?sslmode=disable"}, "BLACKBOX_PG_OWNER_DSN"},
		{"dev plaintext ok", map[string]string{"BLACKBOX_ENV": "dev", "BLACKBOX_PG_OWNER_DSN": "postgres://u@db/x?sslmode=disable"}, ""},
		{"anchor opt-out prod", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_ROLLBACK_ANCHOR": "disabled-dev-only"}, "BLACKBOX_ROLLBACK_ANCHOR"},
		{"anchor opt-out unset env", map[string]string{"BLACKBOX_ROLLBACK_ANCHOR": "disabled-dev-only"}, "BLACKBOX_ROLLBACK_ANCHOR"},
		{"anchor worm prod (validated by anchorwire)", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_ROLLBACK_ANCHOR": "worm"}, ""},
		{"anchor opt-out test env", map[string]string{"BLACKBOX_ENV": "test", "BLACKBOX_ROLLBACK_ANCHOR": "disabled-dev-only"}, ""},
		{"anchor opt-out staging", map[string]string{"BLACKBOX_ENV": "staging", "BLACKBOX_ROLLBACK_ANCHOR": "disabled-dev-only"}, "BLACKBOX_ROLLBACK_ANCHOR"},
		{"anchor opt-out typo env", map[string]string{"BLACKBOX_ENV": "Dev", "BLACKBOX_ROLLBACK_ANCHOR": "disabled-dev-only"}, "BLACKBOX_ROLLBACK_ANCHOR"},
		{"loose-or-missing state key", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_LEDGER_STATE_KEY_FILE": filepath.Join(dir, "none")}, "BLACKBOX_LEDGER_STATE_KEY_FILE"},
		{"anchor opt-out dev", map[string]string{"BLACKBOX_ENV": "dev", "BLACKBOX_ROLLBACK_ANCHOR": "disabled-dev-only"}, ""},
		{"same-uid prod", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_IDISSUER_ALLOW_SAME_UID": "dev-only"}, "ALLOW_SAME_UID"},
		{"missing key file", map[string]string{"BLACKBOX_ENV": "dev", "BLACKBOX_SCOPE_KEY_FILE": filepath.Join(dir, "none")}, "BLACKBOX_SCOPE_KEY_FILE"},
		{"tight tenants file prod", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_IDISSUER_TENANTS_FILE": tight}, ""},
	}
	if runtime.GOOS != "windows" {
		cases = append(cases,
			struct {
				name string
				env  map[string]string
				want string
			}{"loose tenants file prod", map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_IDISSUER_TENANTS_FILE": loose}, "readable by group/other"},
			struct {
				name string
				env  map[string]string
				want string
			}{"loose ledger key staging", map[string]string{"BLACKBOX_ENV": "staging", "BLACKBOX_LEDGER_KEY_FILE": loose}, "readable by group/other"})
	}
	for _, c := range cases {
		err := Safety(env(c.env))
		if c.want == "" && err != nil || c.want != "" && (err == nil || !strings.Contains(err.Error(), c.want)) {
			t.Errorf("%s: want %q, got %v", c.name, c.want, err)
		}
	}
}

func TestProxiesAndOpsBreadth(t *testing.T) {
	base := func(e string, kv ...string) map[string]string {
		m := map[string]string{"BLACKBOX_ENV": e, "BLACKBOX_LISTEN_ADDR": "10.0.0.5:8443", "BLACKBOX_DATAPOOL": "enabled",
			"BLACKBOX_PG_DSN": "postgres://a@db.example/x?sslmode=verify-full", "BLACKBOX_LEDGER_DSN": "postgres://l@db.example/l?sslmode=verify-full",
			"BLACKBOX_SCOPE_KEY_FILE": "/k", "BLACKBOX_LEDGER_STATE_KEY_FILE": "/s", "BLACKBOX_OIDC_ISSUER": "https://idp.example/r", "BLACKBOX_OIDC_AUDIENCE": "bb-control",
			"BLACKBOX_OIDC_ALLOWED_AZP": "bb-portal", "BLACKBOX_REDEEM_STEPUP_AMR": "otp", "BLACKBOX_REDEEM_STEPUP_MAX_AGE": "15m",
			"BLACKBOX_DPOP": "required", "BLACKBOX_PUBLIC_URL": "https://pool.example"} // DPoP mandatory outside dev (DATAPOOL-UI)
		if e == "dev" {
			m["BLACKBOX_LISTEN_ADDR"] = "127.0.0.1:8443"
		}
		for i := 0; i < len(kv); i += 2 {
			m[kv[i]] = kv[i+1]
		}
		return m
	}
	for _, c := range []struct {
		name string
		m    map[string]string
		ok   bool
	}{
		{"prod /24 proxies", base("prod", "BLACKBOX_TRUSTED_PROXY_CIDRS", "10.1.2.0/24"), true},
		{"prod 0.0.0.0/0", base("prod", "BLACKBOX_TRUSTED_PROXY_CIDRS", "0.0.0.0/0"), false},
		{"prod /4", base("prod", "BLACKBOX_TRUSTED_PROXY_CIDRS", "0.0.0.0/4"), false},
		{"prod ::/0", base("prod", "BLACKBOX_TRUSTED_PROXY_CIDRS", "::/0"), false},
		{"prod v6 /48", base("prod", "BLACKBOX_TRUSTED_PROXY_CIDRS", "2001:db8:1::/48"), true},
		{"dev 0.0.0.0/0 tolerated", base("dev", "BLACKBOX_TRUSTED_PROXY_CIDRS", "0.0.0.0/0"), true},
		{"prod ops on all interfaces", base("prod", "BLACKBOX_OPS_LISTEN_ADDR", "0.0.0.0:9090"), false},
		{"prod ops :9090", base("prod", "BLACKBOX_OPS_LISTEN_ADDR", ":9090"), false},
		{"prod ops all + explicit allow", base("prod", "BLACKBOX_OPS_LISTEN_ADDR", "0.0.0.0:9090", "BLACKBOX_OPS_LISTEN_ALLOW_ANY", "yes"), true},
		{"prod ops monitoring IP", base("prod", "BLACKBOX_OPS_LISTEN_ADDR", "10.9.0.5:9090"), true},
	} {
		if _, err := Load(env(c.m)); (err == nil) != c.ok {
			t.Errorf("%s: ok=%v err=%v", c.name, c.ok, err)
		}
	}
}
