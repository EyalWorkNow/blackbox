package config

import (
	"testing"
	"time"
)

func env(m map[string]string) func(string) (string, bool) {
	return func(k string) (string, bool) { v, ok := m[k]; return v, ok }
}

func TestLoad(t *testing.T) {
	cases := []struct {
		name, env, addr string
		ok              bool
	}{
		{"dev loopback v4", "dev", "127.0.0.1:8080", true},
		{"dev loopback v4 other", "dev", "127.0.0.2:8080", true},
		{"dev loopback v6", "dev", "[::1]:8080", true},
		{"dev v4-mapped loopback", "dev", "[::ffff:127.0.0.1]:8080", true},
		{"prod all ifaces", "prod", ":8080", true},
		{"staging ip", "staging", "10.0.0.5:8443", true},
		{"dev 0.0.0.0", "dev", "0.0.0.0:8080", false},
		{"dev all ifaces", "dev", ":8080", false},
		{"dev hostname localhost", "dev", "localhost:8080", false},
		{"prod hostname", "prod", "example.com:8080", false},
		{"dev public ip", "dev", "8.8.8.8:8080", false},
		{"empty port", "dev", "127.0.0.1:", false},
		{"non-numeric port", "dev", "127.0.0.1:abc", false},
		{"port zero", "prod", ":0", false},
		{"port too big", "prod", ":99999", false},
		{"no port", "prod", "8080", false},
		{"unknown env", "test", "127.0.0.1:1", false},
		{"blank env", "  ", "127.0.0.1:1", false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			_, err := Load(env(map[string]string{"BLACKBOX_ENV": c.env, "BLACKBOX_LISTEN_ADDR": c.addr}))
			if (err == nil) != c.ok {
				t.Fatalf("ok=%v err=%v", c.ok, err)
			}
		})
	}
	if _, err := Load(env(map[string]string{})); err == nil {
		t.Fatal("empty environment must fail")
	}
	if _, err := Load(env(map[string]string{"BLACKBOX_ENV": "dev"})); err == nil {
		t.Fatal("missing addr must fail")
	}
}

func TestLoadDataPool(t *testing.T) {
	base := func(extra map[string]string) map[string]string {
		m := map[string]string{"BLACKBOX_ENV": "dev", "BLACKBOX_LISTEN_ADDR": "127.0.0.1:1", "BLACKBOX_DATAPOOL": "enabled",
			"BLACKBOX_PG_DSN": "postgres://x@127.0.0.1/db", "BLACKBOX_SCOPE_KEY_FILE": "/k",
			"BLACKBOX_OIDC_ISSUER": "http://127.0.0.1:1/realms/blackbox", "BLACKBOX_OIDC_AUDIENCE": "bb-control",
			"BLACKBOX_OIDC_ALLOWED_AZP": "bb-portal, bb-desktop", "BLACKBOX_LEDGER_DSN": "postgres://w@127.0.0.1/ledger",
			"BLACKBOX_LEDGER_STATE_KEY_FILE": "/sk",
			"BLACKBOX_REDEEM_STEPUP_AMR":     "otp, hwk", "BLACKBOX_REDEEM_STEPUP_MAX_AGE": "15m", "BLACKBOX_DPOP": "disabled-dev-only"}
		for k, v := range extra {
			if v == "-" {
				delete(m, k)
			} else {
				m[k] = v
			}
		}
		return m
	}
	c, err := Load(env(base(nil)))
	if err != nil || c.DataPool == nil || len(c.DataPool.AllowedAZP) != 2 || len(c.DataPool.StepUpAMR) != 2 || c.DataPool.StepUpMaxAge != 15*time.Minute {
		t.Fatalf("valid config rejected: %v %+v", err, c.DataPool)
	}
	if c, err := Load(env(base(map[string]string{"BLACKBOX_TRUSTED_PROXY_CIDRS": "10.0.0.0/8, fd00::/8"}))); err != nil || len(c.DataPool.TrustedProxies) != 2 {
		t.Fatalf("trusted proxies: %v", err)
	}
	if len(c.DataPool.TrustedProxies) != 0 {
		t.Fatal("trusted proxies without configuration")
	}
	if c.DataPool.OIDCCAFile != "" {
		t.Fatal("IdP CA file without configuration")
	}
	if c, err := Load(env(base(map[string]string{"BLACKBOX_OIDC_CA_FILE": " /etc/idp-ca.pem "}))); err != nil || c.DataPool.OIDCCAFile != "/etc/idp-ca.pem" {
		t.Fatalf("IdP CA file: %v %+v", err, c.DataPool)
	}
	if c, err := Load(env(base(map[string]string{"BLACKBOX_WEB_DIR": "/w", "BLACKBOX_WEB_OIDC_CLIENT_ID": "bb-portal"}))); err != nil || c.DataPool.WebDir != "/w" {
		t.Fatalf("web app: %v", err)
	}
	if c, err := Load(env(base(map[string]string{"BLACKBOX_DPOP": "required", "BLACKBOX_PUBLIC_URL": "http://127.0.0.1:8080"}))); err != nil || !c.DataPool.DPoPRequired {
		t.Fatalf("dpop: %v", err)
	}
	prod := map[string]string{"BLACKBOX_ENV": "prod", "BLACKBOX_LISTEN_ADDR": ":1", "BLACKBOX_OIDC_ISSUER": "https://idp.example/realms/b",
		"BLACKBOX_PG_DSN": "postgres://x/db?sslmode=verify-full", "BLACKBOX_LEDGER_DSN": "postgres://w/l?sslmode=verify-full",
		"BLACKBOX_DPOP": "required", "BLACKBOX_PUBLIC_URL": "https://pool.example"}
	if c, err := Load(env(base(prod))); err != nil || c.DataPool.ActionStepUpMaxAge != 10*time.Minute {
		t.Fatalf("prod with dpop rejected: %v", err)
	}
	if c, err := Load(env(base(map[string]string{"BLACKBOX_DATAPOOL": "-"}))); err != nil || c.DataPool != nil {
		t.Fatalf("disabled by default: %v", err)
	}
	for name, extra := range map[string]map[string]string{
		"bogus switch":        {"BLACKBOX_DATAPOOL": "yes"},
		"missing dsn":         {"BLACKBOX_PG_DSN": "-"},
		"missing key":         {"BLACKBOX_SCOPE_KEY_FILE": "-"},
		"missing issuer":      {"BLACKBOX_OIDC_ISSUER": "-"},
		"missing audience":    {"BLACKBOX_OIDC_AUDIENCE": "-"},
		"empty azp":           {"BLACKBOX_OIDC_ALLOWED_AZP": " , "},
		"relative issuer":     {"BLACKBOX_OIDC_ISSUER": "/realms/x"},
		"http issuer in prod": {"BLACKBOX_ENV": "prod", "BLACKBOX_LISTEN_ADDR": ":1", "BLACKBOX_PG_DSN": "postgres://x/db?sslmode=verify-full"},
		"missing ledger":      {"BLACKBOX_LEDGER_DSN": "-"},
		"missing state key":   {"BLACKBOX_LEDGER_STATE_KEY_FILE": "-"},
		"no step-up method":   {"BLACKBOX_REDEEM_STEPUP_AMR": " , "},
		"missing step-up age": {"BLACKBOX_REDEEM_STEPUP_MAX_AGE": "-"},
		"zero step-up age":    {"BLACKBOX_REDEEM_STEPUP_MAX_AGE": "0s"},
		"huge step-up age":    {"BLACKBOX_REDEEM_STEPUP_MAX_AGE": "720h"},
		"no tls ledger prod":  {"BLACKBOX_ENV": "prod", "BLACKBOX_LISTEN_ADDR": ":1", "BLACKBOX_OIDC_ISSUER": "https://idp.example/realms/b", "BLACKBOX_PG_DSN": "postgres://x/db?sslmode=verify-full"},
		"bad proxy cidr":      {"BLACKBOX_TRUSTED_PROXY_CIDRS": "10.0.0.0/8, nonsense"},
		"non-canonical cidr":  {"BLACKBOX_TRUSTED_PROXY_CIDRS": "10.1.2.3/8"},
		"web dir only":        {"BLACKBOX_WEB_DIR": "/w"},
		"dpop bogus":          {"BLACKBOX_DPOP": "maybe"},
		"zero action step-up": {"BLACKBOX_STEPUP_MAX_AGE": "0s"},
		"long action step-up in prod": {"BLACKBOX_ENV": "prod", "BLACKBOX_LISTEN_ADDR": ":1", "BLACKBOX_OIDC_ISSUER": "https://idp.example/realms/b",
			"BLACKBOX_PG_DSN": "postgres://x/db?sslmode=verify-full", "BLACKBOX_LEDGER_DSN": "postgres://w/l?sslmode=verify-full",
			"BLACKBOX_DPOP": "required", "BLACKBOX_PUBLIC_URL": "https://pool.example", "BLACKBOX_STEPUP_MAX_AGE": "31m"},
		"dpop without url":   {"BLACKBOX_DPOP": "required"},
		"dpop url with path": {"BLACKBOX_DPOP": "required", "BLACKBOX_PUBLIC_URL": "http://127.0.0.1:1/x"},
		"no dpop in prod":    {"BLACKBOX_ENV": "prod", "BLACKBOX_LISTEN_ADDR": ":1", "BLACKBOX_OIDC_ISSUER": "https://idp.example/realms/b", "BLACKBOX_PG_DSN": "postgres://x/db?sslmode=verify-full", "BLACKBOX_LEDGER_DSN": "postgres://w/l?sslmode=verify-full"},
		"web client only":    {"BLACKBOX_WEB_OIDC_CLIENT_ID": "bb-portal"},
		"web client not azp": {"BLACKBOX_WEB_DIR": "/w", "BLACKBOX_WEB_OIDC_CLIENT_ID": "bb-other"},
		"no tls dsn in prod": {"BLACKBOX_ENV": "prod", "BLACKBOX_LISTEN_ADDR": ":1", "BLACKBOX_OIDC_ISSUER": "https://idp.example/realms/b"},
	} {
		if _, err := Load(env(base(extra))); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOpsListenAddr(t *testing.T) {
	base := map[string]string{"BLACKBOX_ENV": "dev", "BLACKBOX_LISTEN_ADDR": "127.0.0.1:8080"}
	for addr, ok := range map[string]bool{
		"127.0.0.1:9090": true,
		"0.0.0.0:9090":   false, // dev: loopback only, like the API listener
		"127.0.0.1:8080": false, // same as the API listener
		"localhost:9090": false,
	} {
		m := map[string]string{"BLACKBOX_OPS_LISTEN_ADDR": addr}
		for k, v := range base {
			m[k] = v
		}
		c, err := Load(env(m))
		if (err == nil) != ok {
			t.Errorf("%s: ok=%v err=%v", addr, ok, err)
		}
		if ok && c.OpsListenAddr != addr {
			t.Errorf("%s: not set", addr)
		}
	}
	if c, err := Load(env(base)); err != nil || c.OpsListenAddr != "" {
		t.Fatalf("optional: %v %q", err, c.OpsListenAddr)
	}
}
