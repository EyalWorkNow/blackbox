//go:build unix

package anchorwire

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func devKey(t *testing.T) (seedHex, pubB64, pubPEM string) {
	t.Helper()
	seed := make([]byte, 32)
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	der, err := x509.MarshalPKIXPublicKey(ed25519.NewKeyFromSeed(seed).Public())
	if err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(seed), base64.StdEncoding.EncodeToString(der), string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))
}

const lid = "4b1f6c2e-0000-4000-8000-000000000001"

func base(t *testing.T, env string) map[string]string {
	seed, pub, _ := devKey(t)
	return map[string]string{
		"X_ENV": env, "X_ROLLBACK_ANCHOR": "worm", "X_LEDGER_ID": lid,
		"X_ANCHOR_WORM_ENDPOINT": "http://worm:9000", "X_ANCHOR_WORM_BUCKET": "bb-anchor", "X_ANCHOR_WORM_PREFIX": "ledger/" + lid + "/",
		"X_ANCHOR_WORM_CREDENTIALS_FILE": credFile(t, 0o600), "X_ANCHOR_PUBLIC_KEY": pub,
		"X_ANCHOR_SIGNER": "dev-ed25519", "X_ANCHOR_SIGNER_KEY_REF": seed,
	}
}

// credFile writes a WORM credentials file (values built at runtime, test only).
func credFile(t *testing.T, mode os.FileMode) string {
	return credFileBody(t, mode, "access_key_id="+strings.Repeat("a", 8)+"\nsecret_access_key="+strings.Repeat("b", 16)+"\n")
}

func credFileBody(t *testing.T, mode os.FileMode, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "worm.cred")
	if err := os.WriteFile(p, []byte(body), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(p, mode); err != nil { // umask-independent
		t.Fatal(err)
	}
	return p
}

func symlinkTo(t *testing.T, target string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "link.cred")
	if err := os.Symlink(target, p); err != nil {
		t.Fatal(err)
	}
	return p
}

func load(m map[string]string, role Role) (Config, error) {
	return Load(func(k string) (string, bool) { v, ok := m[k]; return v, ok }, "X_", role)
}

func with(m map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range m {
		out[k] = v
	}
	for i := 0; i < len(kv); i += 2 {
		if kv[i+1] == "<unset>" {
			delete(out, kv[i])
		} else {
			out[kv[i]] = kv[i+1]
		}
	}
	return out
}

// The escape hatch is accepted only in an explicit dev/test environment.
func TestDisabledOnlyInDevOrTest(t *testing.T) {
	for _, env := range []string{"dev", "test"} {
		c, err := load(map[string]string{"X_ENV": env, "X_ROLLBACK_ANCHOR": Disabled}, Reader)
		if err != nil || !c.Disabled {
			t.Fatalf("%s: disabled must be accepted: %+v %v", env, c, err)
		}
	}
	for _, env := range []string{"prod", "production", "staging", "", "Dev", "devel"} {
		c, err := load(map[string]string{"X_ENV": env, "X_ROLLBACK_ANCHOR": Disabled}, Writer)
		if err == nil || c.Disabled {
			t.Fatalf("env %q: disabled-dev-only must be refused (got %+v)", env, c)
		}
		t.Logf("env %q + disabled: %v", env, err)
	}
	for _, mode := range []string{"", "disabled", "off", "none"} {
		if _, err := load(map[string]string{"X_ENV": "dev", "X_ROLLBACK_ANCHOR": mode}, Reader); err == nil {
			t.Fatalf("mode %q accepted", mode)
		}
	}
}

func TestValidConfig(t *testing.T) {
	_, _, pemKey := devKey(t)
	for _, m := range []map[string]string{base(t, "dev"), with(base(t, "test"), "X_ANCHOR_PUBLIC_KEY", pemKey)} {
		c, err := load(m, Writer)
		if err != nil {
			t.Fatal(err)
		}
		if c.Disabled || c.MaxAge != time.Minute || c.Refresh != time.Second || c.Retain != 30*24*time.Hour || c.Interval != 10*time.Second || c.signer == nil || c.Pub == nil {
			t.Fatalf("%+v", c)
		}
	}
	// Production bounds do not apply in dev/test; raising the retention floor works.
	if _, err := load(with(base(t, "test"), "X_ANCHOR_MAX_AGE", "2h", "X_ANCHOR_RETAIN", "3h"), Writer); err != nil {
		t.Fatalf("test env with lax bounds: %v", err)
	}
	prod := with(base(t, "production"), "X_ANCHOR_WORM_ENDPOINT", "https://s3.example", "X_ANCHOR_SIGNER", "openbao-transit",
		"X_ANCHOR_SIGNER_KEY_REF", "bb-checkpoint", "X_ANCHOR_BAO_ADDR", "https://bao.example", "X_ANCHOR_BAO_TOKEN_FILE", credFileBody(t, 0o600, "tok\n"))
	c, err := load(prod, Writer)
	if err != nil || c.Env != "prod" {
		t.Fatalf("prod config refused: %v %q", err, c.Env)
	}
}

// Misconfiguration refuses start-up (each case is a mutation of a valid config).
func TestMisconfigRefused(t *testing.T) {
	_, _, pemKey := devKey(t)
	prod := with(base(t, "prod"), "X_ANCHOR_WORM_ENDPOINT", "https://s3.example", "X_ANCHOR_SIGNER", "openbao-transit",
		"X_ANCHOR_SIGNER_KEY_REF", "k", "X_ANCHOR_BAO_ADDR", "https://bao.example", "X_ANCHOR_BAO_TOKEN_FILE", credFileBody(t, 0o600, "tok\n"))
	cases := map[string]struct {
		m    map[string]string
		role Role
		want string
	}{
		"typo env is production":         {with(base(t, "dev"), "X_ENV", "devel"), Writer, "refused outside dev/test"},
		"Dev env is production":          {with(base(t, "dev"), "X_ENV", "Dev"), Writer, "refused outside dev/test"},
		"unset env is production":        {with(base(t, "dev"), "X_ENV", "<unset>"), Writer, "refused outside dev/test"},
		"unknown mode":                   {with(base(t, "dev"), "X_ROLLBACK_ANCHOR", "on"), Reader, "ROLLBACK_ANCHOR must be"},
		"no bucket":                      {with(base(t, "dev"), "X_ANCHOR_WORM_BUCKET", ""), Reader, "BUCKET is required"},
		"no prefix":                      {with(base(t, "dev"), "X_ANCHOR_WORM_PREFIX", "<unset>"), Reader, "PREFIX is required"},
		"prefix without slash":           {with(base(t, "dev"), "X_ANCHOR_WORM_PREFIX", "ledger/"+lid), Reader, "must be <base>/<X_LEDGER_ID>/"},
		"prefix of another ledger":       {with(base(t, "dev"), "X_ANCHOR_WORM_PREFIX", "ledger/x/"), Reader, "must be <base>/<X_LEDGER_ID>/"},
		"prefix without base":            {with(base(t, "dev"), "X_ANCHOR_WORM_PREFIX", lid+"/"), Reader, "must be <base>/<X_LEDGER_ID>/"},
		"credentials symlink":            {with(base(t, "dev"), "X_ANCHOR_WORM_CREDENTIALS_FILE", symlinkTo(t, credFile(t, 0o600))), Reader, "CREDENTIALS_FILE"},
		"credentials directory":          {with(base(t, "dev"), "X_ANCHOR_WORM_CREDENTIALS_FILE", t.TempDir()), Reader, "not a regular file"},
		"prod max age ceiling":           {with(prod, "X_ANCHOR_MAX_AGE", "16m"), Reader, "ANCHOR_MAX_AGE=16m0s exceeds the production ceiling"},
		"prod skew ceiling":              {with(prod, "X_ANCHOR_MAX_SKEW", "3m"), Reader, "ANCHOR_MAX_SKEW=3m0s exceeds"},
		"prod cold start ceiling":        {with(prod, "X_ANCHOR_COLD_START_TIMEOUT", "31m"), Reader, "ANCHOR_COLD_START_TIMEOUT=31m0s exceeds"},
		"prod retain floor":              {with(prod, "X_ANCHOR_RETAIN", "719h"), Writer, "below the production floor 720h0m0s"},
		"prod raised retain floor":       {with(prod, "X_ANCHOR_RETAIN_MIN", "2000h"), Writer, "below the production floor 2000h0m0s"},
		"prod timeout ceiling":           {with(prod, "X_ANCHOR_TIMEOUT", "16s"), Reader, "ANCHOR_TIMEOUT=16s exceeds the production ceiling 15s"},
		"watch above interval":           {with(base(t, "dev"), "X_ANCHOR_WATCH", "11s"), Writer, "ANCHOR_WATCH must be <= ANCHOR_INTERVAL"},
		"write timeout >= max age":       {with(base(t, "dev"), "X_ANCHOR_WRITE_TIMEOUT", "60s"), Writer, "ANCHOR_WRITE_TIMEOUT=1m0s must be below"},
		"prod write timeout > max age/2": {with(prod, "X_ANCHOR_WRITE_TIMEOUT", "31s"), Writer, "ANCHOR_WRITE_TIMEOUT=31s must be below"},
		"ledger id not a uuid":           {with(base(t, "dev"), "X_LEDGER_ID", "ledger-1", "X_ANCHOR_WORM_PREFIX", "ledger/ledger-1/"), Reader, "canonical lowercase UUID"},
		"ledger id upper case":           {with(base(t, "dev"), "X_LEDGER_ID", strings.ToUpper(lid), "X_ANCHOR_WORM_PREFIX", "ledger/"+strings.ToUpper(lid)+"/"), Reader, "canonical lowercase UUID"},
		"interval above max age/2":       {with(base(t, "dev"), "X_ANCHOR_INTERVAL", "30s"), Writer, "INTERVAL must be below ANCHOR_MAX_AGE/2"},
		"bao token file world-read":      {with(prod, "X_ANCHOR_BAO_TOKEN_FILE", credFileBody(t, 0o644, "tok\n")), Writer, "BAO_TOKEN_FILE"},
		"bao token file empty":           {with(prod, "X_ANCHOR_BAO_TOKEN_FILE", credFileBody(t, 0o600, "\n")), Writer, "BAO_TOKEN_FILE: empty"},
		"no ledger id":                   {with(base(t, "dev"), "X_LEDGER_ID", ""), Reader, "LEDGER_ID is required"},
		"no credentials":                 {with(base(t, "dev"), "X_ANCHOR_WORM_CREDENTIALS_FILE", ""), Reader, "CREDENTIALS_FILE is required"},
		"credentials world-read":         {with(base(t, "dev"), "X_ANCHOR_WORM_CREDENTIALS_FILE", credFile(t, 0o644)), Reader, "readable by group/others"},
		"credentials missing":            {with(base(t, "dev"), "X_ANCHOR_WORM_CREDENTIALS_FILE", "/nonexistent/worm.cred"), Reader, "CREDENTIALS_FILE"},
		"credentials incomplete":         {with(base(t, "dev"), "X_ANCHOR_WORM_CREDENTIALS_FILE", credFileBody(t, 0o600, "access_key_id=a\n")), Reader, "needs access_key_id"},
		"no pinned key":                  {with(base(t, "dev"), "X_ANCHOR_PUBLIC_KEY", ""), Reader, "PUBLIC_KEY is required"},
		"garbage pinned key":             {with(base(t, "dev"), "X_ANCHOR_PUBLIC_KEY", "bm90IGEga2V5"), Reader, "PUBLIC_KEY"},
		"rsa-ish pem":                    {with(base(t, "dev"), "X_ANCHOR_PUBLIC_KEY", strings.Replace(pemKey, "MCow", "MCox", 1)), Reader, "PUBLIC_KEY"},
		"bad max age":                    {with(base(t, "dev"), "X_ANCHOR_MAX_AGE", "-1s"), Reader, "positive duration"},
		"refresh too slow":               {with(base(t, "dev"), "X_ANCHOR_REFRESH", "20s"), Reader, "REFRESH must be"},
		"retain below max age":           {with(base(t, "dev"), "X_ANCHOR_RETAIN", "30s"), Writer, "RETAIN must exceed"},

		"no signer":               {with(base(t, "dev"), "X_ANCHOR_SIGNER", ""), Writer, "SIGNER is required"},
		"unknown signer":          {with(base(t, "dev"), "X_ANCHOR_SIGNER", "hsm"), Writer, "SIGNER must be"},
		"short dev seed":          {with(base(t, "dev"), "X_ANCHOR_SIGNER_KEY_REF", "abcd"), Writer, "32-byte hex seed"},
		"aws kms not wired":       {with(prod, "X_ANCHOR_SIGNER", "aws-kms"), Writer, "not wired"},
		"gcp kms not wired":       {with(prod, "X_ANCHOR_SIGNER", "gcp-kms"), Writer, "not wired"},
		"prod dev signer":         {with(prod, "X_ANCHOR_SIGNER", "dev-ed25519", "X_ANCHOR_SIGNER_KEY_REF", strings.Repeat("ab", 32)), Writer, "refused outside dev/test"},
		"staging dev signer":      {with(prod, "X_ENV", "staging", "X_ANCHOR_SIGNER", "dev-ed25519", "X_ANCHOR_SIGNER_KEY_REF", strings.Repeat("ab", 32)), Writer, "refused outside dev/test"},
		"prod http worm":          {with(prod, "X_ANCHOR_WORM_ENDPOINT", "http://s3.example"), Reader, "must be https"},
		"prod http bao":           {with(prod, "X_ANCHOR_BAO_ADDR", "http://bao.example"), Writer, "ANCHOR_BAO_ADDR must be"},
		"prod bao without token":  {with(prod, "X_ANCHOR_BAO_TOKEN_FILE", ""), Writer, "BAO_TOKEN_FILE is required"},
		"endpoint not a url":      {with(base(t, "dev"), "X_ANCHOR_WORM_ENDPOINT", "worm:9000"), Reader, "not a URL"},
		"prod no anchor mode set": {with(prod, "X_ROLLBACK_ANCHOR", "<unset>"), Reader, "ROLLBACK_ANCHOR must be"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			got, err := load(c.m, c.role)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("want error containing %q, got %v (%+v)", c.want, err, got)
			}
			if got.Disabled {
				t.Fatal("a refused config must not read as disabled")
			}
		})
	}
}
