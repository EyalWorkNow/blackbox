// Command bbkasgw runs the BLACKBOX KAS gateway (dev slice). See internal/gateway.
//
// Configuration (all required):
//
//	BBKASGW_LISTEN        listen address, e.g. 0.0.0.0:18100
//	BBKASGW_PUBLIC_URL    client-visible base URL; also the issuer URL KAS trusts
//	BBKASGW_UPSTREAM      upstream OpenTDF platform URL, e.g. http://127.0.0.1:8080
//	BBKASGW_IDP_ISSUER    expected iss of user tokens
//	BBKASGW_IDP_JWKS      JWKS URL of the user IdP (may differ from the issuer host)
//	BBKASGW_IDP_AUDIENCE  audience user tokens must carry (bb-gateway)
//	BBKASGW_KAS_AUDIENCE  audience of minted KAS tokens (bb-kas)
//	BBKASGW_AUDIT_LOG     append-only JSONL audit file
//	BBKASGW_GRANTS        grant store file
package main

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/audit"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/gateway"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/grants"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/tokens"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	fail := func(msg string, args ...any) {
		log.Error(msg, args...)
		os.Exit(2)
	}
	env := map[string]string{}
	for _, k := range []string{"BBKASGW_LISTEN", "BBKASGW_PUBLIC_URL", "BBKASGW_UPSTREAM", "BBKASGW_IDP_ISSUER", "BBKASGW_IDP_JWKS", "BBKASGW_IDP_AUDIENCE", "BBKASGW_KAS_AUDIENCE", "BBKASGW_AUDIT_LOG", "BBKASGW_GRANTS"} {
		env[k] = strings.TrimSpace(os.Getenv(k))
		if env[k] == "" {
			fail("missing required configuration", "var", k)
		}
	}
	up, err := url.Parse(env["BBKASGW_UPSTREAM"])
	if err != nil || up.Scheme == "" || up.Host == "" || up.Path != "" {
		fail("BBKASGW_UPSTREAM must be scheme://host[:port]")
	}
	if pu, err := url.Parse(env["BBKASGW_PUBLIC_URL"]); err != nil || pu.Scheme == "" || pu.Host == "" || pu.Path != "" {
		fail("BBKASGW_PUBLIC_URL must be scheme://host[:port]")
	}
	sink, err := audit.NewJSONL(env["BBKASGW_AUDIT_LOG"])
	if err != nil {
		fail("audit sink", "error", err)
	}
	store, err := grants.Open(env["BBKASGW_GRANTS"])
	if err != nil {
		fail("grant store", "error", err)
	}
	users, err := tokens.NewValidator(context.Background(), env["BBKASGW_IDP_ISSUER"], env["BBKASGW_IDP_AUDIENCE"], env["BBKASGW_IDP_JWKS"])
	if err != nil {
		fail("idp validator", "error", err)
	}
	iss, err := tokens.NewIssuer(env["BBKASGW_PUBLIC_URL"], env["BBKASGW_KAS_AUDIENCE"])
	if err != nil {
		fail("issuer", "error", err)
	}
	gw, err := gateway.New(gateway.Config{PublicURL: env["BBKASGW_PUBLIC_URL"], Upstream: up, Users: users, Issuer: iss, Grants: store, Sink: sink, Log: log})
	if err != nil {
		fail("gateway", "error", err)
	}
	srv := &http.Server{
		Addr:              env["BBKASGW_LISTEN"],
		Handler:           gw,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Info("bbkasgw listening", "addr", srv.Addr, "upstream", up.Redacted(), "issuer", iss.URL)
	if err := srv.ListenAndServe(); err != nil {
		fail("server", "error", err)
	}
}
