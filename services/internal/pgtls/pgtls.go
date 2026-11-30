// Package pgtls decides whether a PostgreSQL connection string authenticates the
// server: TLS with certificate AND host-name verification on every candidate
// connection, as parsed by pgx itself (no substring matching).
package pgtls

import (
	"errors"
	"net/url"
	"strings"

	"github.com/jackc/pgx/v5/pgconn"
)

// ErrNotVerifyFull: the DSN can connect without a verified TLS session.
var ErrNotVerifyFull = errors.New("connection string must use sslmode=verify-full (TLS with certificate and host-name verification, no plaintext or unverified fallback)")

// VerifyFull accepts URL and key=value forms. It rejects anything pgx would
// connect to without TLS (disable, allow, prefer fallbacks, Unix sockets) or
// without verifying the certificate chain and host name (require, verify-ca).
func VerifyFull(dsn string) error {
	// Ambiguous URLs (repeated sslmode, or the libpq "ssl" alias) are refused even
	// when the last value happens to win safely: the operator's intent is unclear.
	if strings.HasPrefix(dsn, "postgres://") || strings.HasPrefix(dsn, "postgresql://") {
		u, err := url.Parse(dsn)
		if err != nil {
			return ErrNotVerifyFull
		}
		if q := u.Query(); len(q["sslmode"]) > 1 || len(q["ssl"]) > 0 {
			return ErrNotVerifyFull
		}
	}
	pc, err := pgconn.ParseConfig(dsn)
	if err != nil {
		return ErrNotVerifyFull
	}
	return check(pc)
}

// check: the primary connection and every fallback must use verified TLS.
func check(pc *pgconn.Config) error {
	ok := func(c *pgconn.FallbackConfig) bool {
		return c.TLSConfig != nil && !c.TLSConfig.InsecureSkipVerify && c.TLSConfig.ServerName != ""
	}
	if !ok(&pgconn.FallbackConfig{Host: pc.Host, Port: pc.Port, TLSConfig: pc.TLSConfig}) {
		return ErrNotVerifyFull
	}
	for _, f := range pc.Fallbacks {
		if !ok(f) {
			return ErrNotVerifyFull
		}
	}
	return nil
}
