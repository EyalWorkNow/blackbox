package main

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/config"
	"github.com/EyalWorkNow/blackbox/services/control/internal/db"
	"github.com/EyalWorkNow/blackbox/services/control/internal/pool"
)

func readKey(path string) ([]byte, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("scope key: %w", err)
	}
	k, err := hex.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(k) < 32 {
		return nil, errors.New("scope key must be >= 32 bytes, hex encoded")
	}
	return k, nil
}

// subKey derives a purpose-specific key so one secret never serves two uses.
func subKey(k []byte, purpose string) []byte {
	m := hmac.New(sha256.New, k)
	m.Write([]byte("bb-subkey-v1\x00" + purpose))
	return m.Sum(nil)
}

func dataPool(ctx context.Context, cfg config.Config, log *slog.Logger) (*pool.Service, func(), error) {
	d := cfg.DataPool
	key, err := readKey(d.ScopeKeyFile)
	if err != nil {
		return nil, nil, err
	}
	cctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	v, err := auth.NewVerifier(cctx, auth.Config{Issuer: d.OIDCIssuer, Audience: d.OIDCAudience, AllowedAZP: d.AllowedAZP})
	if err != nil {
		return nil, nil, err
	}
	p, err := db.NewPool(ctx, d.PGDSN)
	if err != nil {
		return nil, nil, err
	}
	if err := p.Ping(cctx); err != nil {
		p.Close()
		return nil, nil, fmt.Errorf("database: %w", err)
	}
	return &pool.Service{DB: p, Scoper: db.Scoper{Key: key, TTL: 30 * time.Second}, Verifier: v,
		CursorKey: subKey(key, "cursor"), Log: log}, p.Close, nil
}

// migrate: `control migrate` applies migrations as the owner, refreshes the
// runtime role's grants and installs the scope key. Operator command, not served.
func migrate(ctx context.Context, lookup func(string) (string, bool)) error {
	get := func(k string) (string, error) {
		v, ok := lookup(k)
		if !ok || strings.TrimSpace(v) == "" {
			return "", fmt.Errorf("%s is required", k)
		}
		return strings.TrimSpace(v), nil
	}
	dsn, err1 := get("BLACKBOX_PG_OWNER_DSN")
	role, err2 := get("BLACKBOX_APP_ROLE")
	kf, err3 := get("BLACKBOX_SCOPE_KEY_FILE")
	if err := errors.Join(err1, err2, err3); err != nil {
		return err
	}
	key, err := readKey(kf)
	if err != nil {
		return err
	}
	c, err := pgx.Connect(ctx, dsn)
	if err != nil {
		return err
	}
	defer c.Close(ctx)
	if err := db.Migrate(ctx, c); err != nil {
		return err
	}
	if err := db.GrantApp(ctx, c, role); err != nil {
		return err
	}
	return db.SetScopeKey(ctx, c, key)
}
