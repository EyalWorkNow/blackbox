// Command bbidissuer is the capability-verifying workload-identity issuer of
// the Secrets Broker (VAULT F1, docs/security/vault.md §9). It is the only
// holder of the agent JWT key (OpenBao auth/jwt-agent) and serves the broker
// over a Unix socket that accepts only the broker's uid. Run it as an OS user
// different from the broker's, so the broker cannot read the key file.
//
//	BLACKBOX_IDISSUER_SOCKET          socket path; its directory must be owned by the issuer, no access for others
//	BLACKBOX_IDISSUER_SOCKET_GROUP    group (name or gid) shared with the broker; socket is 0660 with this group
//	BLACKBOX_IDISSUER_BROKER_UID      uid of the broker process (peer credential check); never 0, never the issuer's uid
//	BLACKBOX_IDISSUER_ALLOW_SAME_UID  "dev-only" permits broker uid == issuer uid (tests; removes the OS boundary)
//	BLACKBOX_IDISSUER_AGENT_KEY_FILE  PKCS#8 PEM Ed25519 private key, mode 0600
//	BLACKBOX_IDISSUER_OPS_KEY_FILE    optional: operator key for lease-admin (Terminate); must differ
//	BLACKBOX_IDISSUER_PG_DSN          supervisor DB, role granted RoleIdentity and bound as 'identity'
//	BLACKBOX_IDISSUER_TENANTS_FILE    {"<tenant>": {"id": "<uuid>", "issuer_key_pem": "<PEM>"}}
//	BLACKBOX_IDISSUER_POLICY_VERSION  current Supervisor policy version
//	BLACKBOX_IDISSUER_ISSUER          JWT iss (OpenBao bound_issuer)
package main

import (
	"context"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"os/user"
	"strconv"
	"syscall"
	"time"

	"github.com/EyalWorkNow/blackbox/services/control/internal/brokerauth"
	"github.com/EyalWorkNow/blackbox/services/control/internal/supervisor"
	"github.com/EyalWorkNow/blackbox/services/secretsbroker"
	"github.com/jackc/pgx/v5/pgxpool"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "bbidissuer:", err)
		os.Exit(1)
	}
}

func run() error {
	env := func(k string) string { return os.Getenv("BLACKBOX_IDISSUER_" + k) }
	for _, k := range []string{"SOCKET", "BROKER_UID", "AGENT_KEY_FILE", "PG_DSN", "TENANTS_FILE", "POLICY_VERSION", "ISSUER"} {
		if env(k) == "" {
			return fmt.Errorf("BLACKBOX_IDISSUER_%s is required", k)
		}
	}
	uid, err := strconv.Atoi(env("BROKER_UID"))
	if err != nil || uid < 0 {
		return fmt.Errorf("bad BLACKBOX_IDISSUER_BROKER_UID")
	}
	allowSame := env("ALLOW_SAME_UID") == "dev-only"
	if allowSame && !devOrTest(os.Getenv("BLACKBOX_ENV")) {
		return fmt.Errorf("BLACKBOX_IDISSUER_ALLOW_SAME_UID is accepted only when BLACKBOX_ENV is dev or test")
	}
	if err := brokerauth.CheckBrokerUID(uid, os.Getuid(), allowSame); err != nil {
		return err
	}
	gid := -1
	if g := env("SOCKET_GROUP"); g != "" {
		if gid, err = strconv.Atoi(g); err != nil {
			grp, lerr := user.LookupGroup(g)
			if lerr != nil {
				return fmt.Errorf("BLACKBOX_IDISSUER_SOCKET_GROUP: %v", lerr)
			}
			gid, _ = strconv.Atoi(grp.Gid)
		}
	} else if !allowSame {
		return fmt.Errorf("BLACKBOX_IDISSUER_SOCKET_GROUP is required (the broker connects through this group)")
	}
	pv, err := strconv.Atoi(env("POLICY_VERSION"))
	if err != nil {
		return fmt.Errorf("bad BLACKBOX_IDISSUER_POLICY_VERSION")
	}
	key, err := brokerauth.LoadPrivateKey(env("AGENT_KEY_FILE"))
	if err != nil {
		return err
	}
	tenants, err := brokerauth.LoadTenants(env("TENANTS_FILE"))
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	pool, err := pgxpool.New(ctx, env("PG_DSN"))
	if err != nil {
		return err
	}
	defer pool.Close()
	iss := &brokerauth.Issuer{Tenants: tenants, Online: supervisor.PGIdentity{Pool: pool}, PolicyVersion: pv,
		AgentKey: key, Iss: env("ISSUER"), Aud: "openbao", TTL: secretsbroker.MaxJWTTTL, Log: os.Stderr}
	if f := env("OPS_KEY_FILE"); f != "" {
		ops, err := brokerauth.LoadPrivateKey(f)
		if err != nil {
			return err
		}
		if ops.Equal(key) {
			return fmt.Errorf("operator key must differ from the agent key")
		}
		iss.Ops = &secretsbroker.JWTIssuer{Key: ops, Issuer: env("ISSUER"), Audience: "openbao", TTL: secretsbroker.MaxJWTTTL}
	}
	l, err := brokerauth.Socket{Path: env("SOCKET"), BrokerUID: uid, GID: gid, AllowSameUID: allowSame}.Listen()
	if err != nil {
		return err
	}
	defer os.Remove(env("SOCKET"))
	srv := &http.Server{Handler: brokerauth.Server(iss), ReadHeaderTimeout: 5 * time.Second}
	go func() { <-ctx.Done(); _ = srv.Close() }()
	fmt.Fprintln(os.Stderr, "bbidissuer: listening")
	if err := srv.Serve(l); err != http.ErrServerClosed {
		return err
	}
	return nil
}

// devOrTest is the fail-safe environment test for dev-only escape hatches: any
// value other than exactly "dev" or "test" (unset, "prod", "production", typos)
// is treated as production.
func devOrTest(v string) bool { return v == "dev" || v == "test" }
