package main

import (
	"errors"
	"fmt"
	"strings"

	"github.com/EyalWorkNow/blackbox/services/control/internal/anchorwire"
	"github.com/EyalWorkNow/blackbox/services/control/internal/config"
)

// configCheck validates everything `control` would load at startup (config.Load
// + config.Safety, which every command also enforces itself) and that hex key
// files parse, without opening any network connection. `control config check`
// prints the result and exits 2 on any error.
func configCheck(lookup func(string) (string, bool)) (string, error) {
	cfg, err := config.Load(lookup)
	errs := []error{err, config.Safety(lookup)}
	// Hex key files must also parse (control reads them at use time).
	for _, k := range []string{"BLACKBOX_SCOPE_KEY_FILE", "BLACKBOX_LEDGER_KEY_FILE", "BLACKBOX_LEDGER_STATE_KEY_FILE"} {
		if p := get(lookup, k); p != "" {
			if _, err := readKey(p); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", k, err))
			}
		}
	}
	// The Data Pool server builds its reader rollback anchor at start-up (#30):
	// validate the same anchor settings here (no network access).
	if cfg.DataPool != nil {
		if _, err := anchorwire.Load(lookup, "BLACKBOX_", anchorwire.Reader); err != nil {
			errs = append(errs, fmt.Errorf("rollback anchor: %w", err))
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

func get(lookup func(string) (string, bool), k string) string {
	v, _ := lookup(k)
	return strings.TrimSpace(v)
}
