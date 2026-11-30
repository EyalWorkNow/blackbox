package config

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/EyalWorkNow/blackbox/services/internal/pgtls"
)

// Safety enforces the production-unsafe settings for EVERY control command
// (serve, migrate, ledger-init, reconcile, config check), at startup. It looks
// only at variables that are set. Strict unless BLACKBOX_ENV=dev: an unset or
// unknown environment is treated like production (fail-safe).
func Safety(lookup func(string) (string, bool)) error {
	get := func(k string) string { v, _ := lookup(k); return strings.TrimSpace(v) }
	strict := Env(get("BLACKBOX_ENV")) != EnvDev
	var errs []error
	// Secret files: must exist; outside dev not readable by group/other
	// (POSIX; Windows ACLs are not inspected).
	for _, k := range []string{"BLACKBOX_SCOPE_KEY_FILE", "BLACKBOX_LEDGER_KEY_FILE", "BLACKBOX_IDISSUER_AGENT_KEY_FILE",
		"BLACKBOX_IDISSUER_OPS_KEY_FILE", "BLACKBOX_IDISSUER_TENANTS_FILE"} {
		p := get(k)
		if p == "" {
			continue
		}
		fi, err := os.Stat(p)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", k, err))
			continue
		}
		if strict && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			errs = append(errs, fmt.Errorf("%s: mode %v is readable by group/other (want 0600 or stricter outside dev)", k, fi.Mode().Perm()))
		}
	}
	if strict {
		for _, k := range []string{"BLACKBOX_PG_DSN", "BLACKBOX_LEDGER_DSN", "BLACKBOX_PG_OWNER_DSN", "BLACKBOX_LEDGER_OWNER_DSN",
			"BLACKBOX_LEDGER_READER_DSN", "BLACKBOX_AUDIT_DSN", "BLACKBOX_IDISSUER_PG_DSN"} {
			if v := get(k); v != "" && pgtls.VerifyFull(v) != nil {
				errs = append(errs, fmt.Errorf("%s must use sslmode=verify-full outside dev (parsed, not substring-matched)", k))
			}
		}
	}
	// The rollback anchor is not wired into control: the only accepted value is
	// the explicit dev opt-out, and only in dev (same rule as BBKD_* in PR #30).
	if v, set := lookup("BLACKBOX_ROLLBACK_ANCHOR"); set && (strings.TrimSpace(v) != "disabled-dev-only" || strict) {
		errs = append(errs, errors.New("BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only is accepted only with BLACKBOX_ENV=dev (the anchor is not wired into `control`; joint DB+ledger rollback is NOT detected)"))
	}
	// bbidissuer's escape hatch (broker uid == issuer uid); bbidissuer itself is
	// made dev/test-only fail-safe in PR #35. control refuses it outside dev.
	if _, set := lookup("BLACKBOX_IDISSUER_ALLOW_SAME_UID"); set && strict {
		errs = append(errs, errors.New("BLACKBOX_IDISSUER_ALLOW_SAME_UID is a dev-only escape hatch: refused outside BLACKBOX_ENV=dev"))
	}
	return errors.Join(errs...)
}
