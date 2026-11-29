// Package config loads explicit configuration and fails at startup on anything
// missing or unsafe. There are no implicit defaults for security-relevant values.
package config

import (
	"errors"
	"fmt"
	"net"
	"strings"
)

type Env string

const (
	EnvDev     Env = "dev"
	EnvStaging Env = "staging"
	EnvProd    Env = "prod"
)

type Config struct {
	Env        Env
	ListenAddr string
}

// Load reads from lookup (os.LookupEnv in production, a map in tests).
func Load(lookup func(string) (string, bool)) (Config, error) {
	var errs []error
	req := func(k string) string {
		v, ok := lookup(k)
		if !ok || strings.TrimSpace(v) == "" {
			errs = append(errs, fmt.Errorf("%s is required", k))
		}
		return strings.TrimSpace(v)
	}
	c := Config{Env: Env(req("BLACKBOX_ENV")), ListenAddr: req("BLACKBOX_LISTEN_ADDR")}

	switch c.Env {
	case EnvDev, EnvStaging, EnvProd, "":
	default:
		errs = append(errs, fmt.Errorf("BLACKBOX_ENV %q not one of dev|staging|prod", c.Env))
	}
	if c.ListenAddr != "" {
		host, _, err := net.SplitHostPort(c.ListenAddr)
		if err != nil {
			errs = append(errs, fmt.Errorf("BLACKBOX_LISTEN_ADDR: %w", err))
		} else if c.Env == EnvDev && host != "127.0.0.1" && host != "::1" && host != "localhost" {
			// Dev must never be reachable from the network.
			errs = append(errs, errors.New("BLACKBOX_LISTEN_ADDR must bind loopback in dev"))
		}
	}
	return c, errors.Join(errs...)
}
