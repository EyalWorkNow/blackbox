// Command bbkasgw runs the BLACKBOX KAS gateway (dev slice). See internal/gateway.
//
// Configuration (all required):
//
//	BBKASGW_LISTEN        listen address, e.g. 0.0.0.0:18100 (TLS only)
//	BBKASGW_PUBLIC_URL    client-visible https base URL (htu of client DPoP proofs)
//	BBKASGW_UPSTREAM      upstream OpenTDF platform URL, https://127.0.0.1:8080
//	BBKASGW_TLS_CERT/KEY  gateway server certificate (dev CA)
//	BBKASGW_CA            the only trust anchor for every outbound hop (KAS, IdP, control plane)
//	BBKASGW_CONTROL_URL   control-plane decision endpoint base URL (https)
//	BBKASGW_CONTROL_CERT/KEY  mTLS client certificate "bb-ent-gateway" for the control plane
//	BBKASGW_IDP_ISSUER    expected iss of user tokens
//	BBKASGW_IDP_JWKS      JWKS URL of the user IdP (may differ from the issuer host)
//	BBKASGW_IDP_AUDIENCE  audience user tokens must carry (bb-gateway)
//	BBKASGW_KAS_AUDIENCE  audience of control-plane capabilities (bb-kas)
//	BBKASGW_CAP_ISSUER    iss of capabilities (the control-plane authority KAS trusts)
//	BBKASGW_CAP_JWKS      JWKS URL of that authority
//
// The gateway holds no token-signing key (ADR-0011).
//
//	BBKASGW_AUDIT_LOG     append-only JSONL audit file
package main

import (
	"context"
	"crypto/tls"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/audit"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/decision"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/devtls"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/gateway"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/tokens"
)

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	fail := func(msg string, args ...any) {
		log.Error(msg, args...)
		os.Exit(2)
	}
	env := map[string]string{}
	for _, k := range []string{"BBKASGW_LISTEN", "BBKASGW_PUBLIC_URL", "BBKASGW_UPSTREAM", "BBKASGW_IDP_ISSUER", "BBKASGW_IDP_JWKS", "BBKASGW_IDP_AUDIENCE", "BBKASGW_KAS_AUDIENCE", "BBKASGW_AUDIT_LOG", "BBKASGW_CAP_ISSUER", "BBKASGW_CAP_JWKS",
		"BBKASGW_TLS_CERT", "BBKASGW_TLS_KEY", "BBKASGW_CA", "BBKASGW_CONTROL_URL", "BBKASGW_CONTROL_CERT", "BBKASGW_CONTROL_KEY"} {
		env[k] = strings.TrimSpace(os.Getenv(k))
		if env[k] == "" {
			fail("missing required configuration", "var", k)
		}
	}
	for _, k := range []string{"BBKASGW_UPSTREAM", "BBKASGW_PUBLIC_URL", "BBKASGW_CONTROL_URL", "BBKASGW_IDP_JWKS", "BBKASGW_IDP_ISSUER", "BBKASGW_CAP_ISSUER", "BBKASGW_CAP_JWKS"} {
		if err := devtls.RequireHTTPS(k, env[k]); err != nil {
			fail(err.Error())
		}
	}
	up, _ := url.Parse(env["BBKASGW_UPSTREAM"])
	if up.Path != "" {
		fail("BBKASGW_UPSTREAM must be https://host[:port]")
	}
	if pu, _ := url.Parse(env["BBKASGW_PUBLIC_URL"]); pu.Path != "" {
		fail("BBKASGW_PUBLIC_URL must be https://host[:port]")
	}
	// Every outbound hop (KAS, IdP JWKS) trusts only the dev CA.
	if err := devtls.InstallDefault(env["BBKASGW_CA"]); err != nil {
		fail("trust anchor", "error", err)
	}
	ctc, err := devtls.ClientConfig(env["BBKASGW_CA"], env["BBKASGW_CONTROL_CERT"], env["BBKASGW_CONTROL_KEY"])
	if err != nil {
		fail("control-plane client certificate", "error", err)
	}
	sink, err := audit.NewJSONL(env["BBKASGW_AUDIT_LOG"])
	if err != nil {
		fail("audit sink", "error", err)
	}
	users, err := tokens.NewValidator(context.Background(), env["BBKASGW_IDP_ISSUER"], env["BBKASGW_IDP_AUDIENCE"], env["BBKASGW_IDP_JWKS"])
	if err != nil {
		fail("idp validator", "error", err)
	}
	caps, err := tokens.NewValidator(context.Background(), env["BBKASGW_CAP_ISSUER"], env["BBKASGW_KAS_AUDIENCE"], env["BBKASGW_CAP_JWKS"])
	if err != nil {
		fail("capability validator", "error", err)
	}
	ctl := decision.New(env["BBKASGW_CONTROL_URL"], ctc)
	gw, err := gateway.New(gateway.Config{PublicURL: env["BBKASGW_PUBLIC_URL"], Upstream: up, Users: users, Caps: caps, Decider: ctl, Control: ctl, Sink: sink, Log: log})
	if err != nil {
		fail("gateway", "error", err)
	}
	srv := &http.Server{
		Addr:              env["BBKASGW_LISTEN"],
		Handler:           gw,
		TLSConfig:         &tls.Config{MinVersion: tls.VersionTLS12},
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       60 * time.Second,
		WriteTimeout:      120 * time.Second,
		MaxHeaderBytes:    64 << 10,
	}
	log.Info("bbkasgw listening", "addr", srv.Addr, "upstream", up.Redacted(), "capability_issuer", env["BBKASGW_CAP_ISSUER"])
	if err := srv.ListenAndServeTLS(env["BBKASGW_TLS_CERT"], env["BBKASGW_TLS_KEY"]); err != nil {
		fail("server", "error", err)
	}
}
