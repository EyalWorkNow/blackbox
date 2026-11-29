// Package config loads explicit configuration and fails at startup on anything
// missing or unsafe. There are no implicit defaults for security-relevant values.
package config

import (
	"errors"
	"fmt"
	"net"
	"strconv"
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
		errs = append(errs, errors.New("BLACKBOX_ENV must be one of dev|staging|prod"))
	}
	if c.ListenAddr != "" {
		errs = append(errs, checkAddr(c.Env, c.ListenAddr))
	}
	return c, errors.Join(errs...)
}

func checkAddr(env Env, addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("BLACKBOX_LISTEN_ADDR: %w", err)
	}
	if p, err := strconv.Atoi(port); err != nil || p < 1 || p > 65535 {
		return errors.New("BLACKBOX_LISTEN_ADDR: port must be 1-65535")
	}
	if host == "" {
		if env == EnvDev {
			return errors.New("BLACKBOX_LISTEN_ADDR must bind a loopback IP in dev")
		}
		return nil
	}
	ip := net.ParseIP(host)
	if ip == nil {
		// Hostnames are resolved by the system resolver at Listen time and could
		// map anywhere (e.g. a hosts-file entry for "localhost"); require literals.
		return errors.New("BLACKBOX_LISTEN_ADDR host must be an IP literal")
	}
	if env == EnvDev && !ip.IsLoopback() {
		return errors.New("BLACKBOX_LISTEN_ADDR must bind a loopback IP in dev")
	}
	return nil
}
