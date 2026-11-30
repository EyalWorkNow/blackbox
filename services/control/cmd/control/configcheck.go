package main

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"

	"github.com/EyalWorkNow/blackbox/services/control/internal/config"
)

// configCheck validates everything `control` would load at startup, plus the
// operator settings of the migrate / ledger-init / reconcile commands that are
// present in the environment, without opening any network connection.
// `control config check` prints the result and exits 2 on any error.
func configCheck(lookup func(string) (string, bool)) (string, error) {
	cfg, err := config.Load(lookup)
	errs := []error{err}
	env := config.Env(strings.TrimSpace(get(lookup, "BLACKBOX_ENV")))
	// Every key file named anywhere: must parse, and outside dev must not be
	// readable by group/other (POSIX only; Windows ACLs are not inspected).
	for _, k := range []string{"BLACKBOX_SCOPE_KEY_FILE", "BLACKBOX_LEDGER_KEY_FILE", "BLACKBOX_IDISSUER_AGENT_KEY_FILE", "BLACKBOX_IDISSUER_OPS_KEY_FILE"} {
		p := get(lookup, k)
		if p == "" {
			continue
		}
		if strings.HasPrefix(k, "BLACKBOX_IDISSUER_") { // PEM keys: existence + mode only
			if _, err := os.Stat(p); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", k, err))
				continue
			}
		} else if _, err := readKey(p); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", k, err))
			continue
		}
		if fi, err := os.Stat(p); err == nil && env != config.EnvDev && runtime.GOOS != "windows" && fi.Mode().Perm()&0o077 != 0 {
			errs = append(errs, fmt.Errorf("%s: mode %v is readable by group/other (want 0600 or stricter outside dev)", k, fi.Mode().Perm()))
		}
	}
	errs = append(errs, anchorSetting(lookup))
	// bbidissuer's dev escape hatch (broker uid == issuer uid removes the OS boundary). bbidissuer itself
	// refuses it only for BLACKBOX_ENV=production, a value control does not accept (OPS finding).
	if _, set := lookup("BLACKBOX_IDISSUER_ALLOW_SAME_UID"); set && env != config.EnvDev {
		errs = append(errs, errors.New("BLACKBOX_IDISSUER_ALLOW_SAME_UID is a dev-only escape hatch: refused outside BLACKBOX_ENV=dev"))
	}
	for _, k := range []string{"BLACKBOX_PG_OWNER_DSN", "BLACKBOX_LEDGER_OWNER_DSN", "BLACKBOX_LEDGER_READER_DSN", "BLACKBOX_IDISSUER_PG_DSN"} {
		if v := get(lookup, k); v != "" && env != config.EnvDev && !strings.Contains(v, "sslmode=verify-full") {
			errs = append(errs, fmt.Errorf("%s must use sslmode=verify-full outside dev", k))
		}
	}
	if err := errors.Join(errs...); err != nil {
		return "", err
	}
	pool := "disabled"
	if cfg.DataPool != nil {
		pool = "enabled"
	}
	return fmt.Sprintf("config OK: env=%s listen=%s ops_listen=%q datapool=%s", cfg.Env, cfg.ListenAddr, cfg.OpsListenAddr, pool), nil
}

// anchorSetting: the rollback anchor is not wired into `control` yet, so the
// only accepted value is the explicit dev opt-out, and only in dev.
func anchorSetting(lookup func(string) (string, bool)) error {
	v, set := lookup("BLACKBOX_ROLLBACK_ANCHOR")
	if !set {
		return nil
	}
	if strings.TrimSpace(v) != "disabled-dev-only" || strings.TrimSpace(get(lookup, "BLACKBOX_ENV")) != string(config.EnvDev) {
		return errors.New("BLACKBOX_ROLLBACK_ANCHOR=disabled-dev-only is accepted only with BLACKBOX_ENV=dev (the anchor is not wired into `control`; joint DB+ledger rollback is NOT detected)")
	}
	return nil
}

func get(lookup func(string) (string, bool), k string) string {
	v, _ := lookup(k)
	return strings.TrimSpace(v)
}
