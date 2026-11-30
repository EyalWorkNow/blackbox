// Package config loads explicit configuration and fails at startup on anything
// missing or unsafe. There are no implicit defaults for security-relevant values.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/EyalWorkNow/blackbox/services/internal/pgtls"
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
	// OpsListenAddr (BLACKBOX_OPS_LISTEN_ADDR, optional): a second listener
	// that serves only GET /metrics, so metrics are never on the public port.
	OpsListenAddr string
	DataPool      *DataPool // nil unless BLACKBOX_DATAPOOL=enabled
}

// DataPool configures the Data Pool / data room API (workstream D). When
// enabled, every value is required; nothing falls back to a default.
type DataPool struct {
	PGDSN        string   // runtime role (bb_app), never the owner
	ScopeKeyFile string   // hex, >= 32 bytes; same key as bb.scope_key
	OIDCIssuer   string   // exact issuer URL
	OIDCAudience string   // resource-server client id (bb-control)
	AllowedAZP   []string // client ids allowed to call the API
	// OIDCCAFile (BLACKBOX_OIDC_CA_FILE, optional): PEM trust anchor(s) for the
	// IdP's HTTPS (discovery, JWKS) when it uses a private CA. When set, ONLY
	// these CAs are trusted for the IdP; empty: the system roots.
	OIDCCAFile string
	LedgerDSN  string // revocation ledger (DATA-04), ledger WRITER role
	// Ledger STATE key file (hex, >= 32 bytes): authenticates the ledger's
	// online answers when the API verifies the acting membership (DATA-06).
	LedgerStateKeyFile string
	// Step-up for invitation redemption (RFC 9470): an amr value in StepUpAMR
	// or an acr value in StepUpACR, from an authentication at most StepUpMaxAge old.
	StepUpAMR, StepUpACR []string
	StepUpMaxAge         time.Duration
	// ActionStepUpMaxAge (BLACKBOX_STEPUP_MAX_AGE, default 10m, at most 30m
	// outside dev): the same methods, for destructive or privilege-granting
	// pool actions (member add/remove, grants, invitations, guest revoke/expiry,
	// legal hold, retention, purge, device state, kill).
	ActionStepUpMaxAge time.Duration
	// Reverse proxies whose X-Forwarded-For is trusted for the client address
	// of rate limits (BLACKBOX_TRUSTED_PROXY_CIDRS, comma-separated CIDRs).
	// Empty: the TCP peer is the client.
	TrustedProxies []netip.Prefix
	// Web application (apps/datapool-web) served on the API origin: the built
	// directory (BLACKBOX_WEB_DIR) and the public OIDC client it signs in with
	// (BLACKBOX_WEB_OIDC_CLIENT_ID, must be one of AllowedAZP). Both or neither.
	WebDir, WebClientID string
	// Optional: TENANT-BOUND Supervisor roles (migration 0202) for the console's
	// kill switch (BLACKBOX_SUP_KILL_DSN, sup.tenant_kill only) and audit-chain
	// view (BLACKBOX_SUP_AUDIT_DSN, sup.tenant_audit only). Never the Supervisor's
	// global admin/auditor roles: control refuses them at startup.
	SupKillDSN, SupAuditDSN string
	// DPoP (RFC 9449) sender-constrained tokens: BLACKBOX_DPOP=required with
	// BLACKBOX_PUBLIC_URL (the origin clients call, for htu). Only dev may set
	// BLACKBOX_DPOP=disabled-dev-only (bearer tokens accepted).
	// Protected uploads (optional): S3-compatible object store for ciphertext
	// (BLACKBOX_OBJECT_STORE_ENDPOINT/_BUCKET/_REGION/_CREDENTIALS_FILE: a 0600 file with
	// access_key_id=… and secret_access_key=… lines), the size cap
	// (BLACKBOX_UPLOAD_MAX_BYTES, default 80 MiB) and the KAS URLs a container may
	// name (BLACKBOX_TDF_KAS_URLS, comma-separated, required with the store).
	ObjectStoreEndpoint, ObjectStoreBucket, ObjectStoreRegion, ObjectStoreCredentialsFile string
	UploadMaxBytes                                                                        int64
	TDFKASURLs                                                                            []string
	UploadClients                                                                         []string // BLACKBOX_UPLOAD_CLIENTS (default bb-desktop)
	UploadTempDir                                                                         string   // BLACKBOX_UPLOAD_TMP_DIR (default the OS temp dir)
	// Device state relay to bbkasdecide (optional; all or none): BLACKBOX_DEVICE_ADMIN_URL (https),
	// _HTU_BASE (gateway URL of the administrator's proof), _CA_FILE, _CERT_FILE, _KEY_FILE (mTLS bb-ent-admin).
	DeviceAdminURL, DeviceAdminHTUBase, DeviceAdminCA, DeviceAdminCert, DeviceAdminKey string
	DPoPRequired                                                                          bool
	PublicURL                                                                             string
}

func list(v string) (out []string) {
	for _, z := range strings.Split(v, ",") {
		if z = strings.TrimSpace(z); z != "" {
			out = append(out, z)
		}
	}
	return out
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
	if v, _ := lookup("BLACKBOX_OPS_LISTEN_ADDR"); strings.TrimSpace(v) != "" {
		c.OpsListenAddr = strings.TrimSpace(v)
		if err := checkAddr(c.Env, c.OpsListenAddr); err != nil {
			errs = append(errs, fmt.Errorf("BLACKBOX_OPS_LISTEN_ADDR: %w", err))
		} else if c.OpsListenAddr == c.ListenAddr {
			errs = append(errs, errors.New("BLACKBOX_OPS_LISTEN_ADDR must differ from BLACKBOX_LISTEN_ADDR"))
		} else if allAddrs(c.OpsListenAddr) {
			if v, _ := lookup("BLACKBOX_OPS_LISTEN_ALLOW_ANY"); strings.TrimSpace(v) != "yes" {
				errs = append(errs, errors.New("BLACKBOX_OPS_LISTEN_ADDR binds every interface (unauthenticated /readyz and /metrics): bind a monitoring-network IP, or set BLACKBOX_OPS_LISTEN_ALLOW_ANY=yes"))
			}
		}
	}
	switch v, _ := lookup("BLACKBOX_DATAPOOL"); strings.TrimSpace(v) {
	case "", "disabled":
	case "enabled":
		d := &DataPool{
			PGDSN:              req("BLACKBOX_PG_DSN"),
			ScopeKeyFile:       req("BLACKBOX_SCOPE_KEY_FILE"),
			OIDCIssuer:         req("BLACKBOX_OIDC_ISSUER"),
			OIDCAudience:       req("BLACKBOX_OIDC_AUDIENCE"),
			LedgerDSN:          req("BLACKBOX_LEDGER_DSN"),
			LedgerStateKeyFile: req("BLACKBOX_LEDGER_STATE_KEY_FILE"),
			AllowedAZP:         list(req("BLACKBOX_OIDC_ALLOWED_AZP")),
		}
		if v, _ := lookup("BLACKBOX_OIDC_CA_FILE"); strings.TrimSpace(v) != "" {
			d.OIDCCAFile = strings.TrimSpace(v)
		}
		amr, _ := lookup("BLACKBOX_REDEEM_STEPUP_AMR")
		acr, _ := lookup("BLACKBOX_REDEEM_STEPUP_ACR")
		d.StepUpAMR, d.StepUpACR = list(amr), list(acr)
		if len(d.StepUpAMR) == 0 && len(d.StepUpACR) == 0 {
			errs = append(errs, errors.New("BLACKBOX_REDEEM_STEPUP_AMR or BLACKBOX_REDEEM_STEPUP_ACR is required (redemption requires MFA)"))
		}
		if v := req("BLACKBOX_REDEEM_STEPUP_MAX_AGE"); v != "" {
			age, err := time.ParseDuration(v)
			if err != nil || age <= 0 || age > 24*time.Hour {
				errs = append(errs, errors.New("BLACKBOX_REDEEM_STEPUP_MAX_AGE must be a duration in (0, 24h]"))
			}
			d.StepUpMaxAge = age
		}
		if v, _ := lookup("BLACKBOX_TRUSTED_PROXY_CIDRS"); strings.TrimSpace(v) != "" {
			for _, cidr := range list(v) {
				p, err := netip.ParsePrefix(cidr)
				if err != nil || p != p.Masked() {
					errs = append(errs, fmt.Errorf("BLACKBOX_TRUSTED_PROXY_CIDRS: %q is not a canonical CIDR", cidr))
					continue
				}
				// Outside dev, trusting a huge range lets any client set its own
				// address for rate limiting: refuse IPv4 shorter than /8, IPv6 than /32.
				if c.Env != EnvDev && ((p.Addr().Is4() && p.Bits() < 8) || (!p.Addr().Is4() && p.Bits() < 32)) {
					errs = append(errs, fmt.Errorf("BLACKBOX_TRUSTED_PROXY_CIDRS: %q is too broad outside dev", cidr))
					continue
				}
				d.TrustedProxies = append(d.TrustedProxies, p)
			}
		}
		d.WebDir, _ = lookup("BLACKBOX_WEB_DIR")
		d.WebClientID, _ = lookup("BLACKBOX_WEB_OIDC_CLIENT_ID")
		d.WebDir, d.WebClientID = strings.TrimSpace(d.WebDir), strings.TrimSpace(d.WebClientID)
		d.ActionStepUpMaxAge = 10 * time.Minute
		if v, ok := lookup("BLACKBOX_STEPUP_MAX_AGE"); ok && strings.TrimSpace(v) != "" {
			age, err := time.ParseDuration(strings.TrimSpace(v))
			ceiling := 30 * time.Minute
			if c.Env == EnvDev {
				ceiling = 24 * time.Hour
			}
			if err != nil || age <= 0 || age > ceiling {
				errs = append(errs, errors.New("BLACKBOX_STEPUP_MAX_AGE must be a duration in (0, 30m] (dev: 24h)"))
			}
			d.ActionStepUpMaxAge = age
		}
		opt := func(k string) string { v, _ := lookup(k); return strings.TrimSpace(v) }
		d.ObjectStoreEndpoint, d.ObjectStoreBucket = opt("BLACKBOX_OBJECT_STORE_ENDPOINT"), opt("BLACKBOX_OBJECT_STORE_BUCKET")
		d.ObjectStoreRegion, d.ObjectStoreCredentialsFile = opt("BLACKBOX_OBJECT_STORE_REGION"), opt("BLACKBOX_OBJECT_STORE_CREDENTIALS_FILE")
		if v := opt("BLACKBOX_UPLOAD_CLIENTS"); v != "" {
			d.UploadClients = list(v)
		}
		d.UploadTempDir = opt("BLACKBOX_UPLOAD_TMP_DIR")
		d.DeviceAdminURL, d.DeviceAdminHTUBase = opt("BLACKBOX_DEVICE_ADMIN_URL"), opt("BLACKBOX_DEVICE_ADMIN_HTU_BASE")
		d.DeviceAdminCA, d.DeviceAdminCert, d.DeviceAdminKey = opt("BLACKBOX_DEVICE_ADMIN_CA_FILE"), opt("BLACKBOX_DEVICE_ADMIN_CERT_FILE"), opt("BLACKBOX_DEVICE_ADMIN_KEY_FILE")
		set := 0
		for _, v := range []string{d.DeviceAdminURL, d.DeviceAdminHTUBase, d.DeviceAdminCA, d.DeviceAdminCert, d.DeviceAdminKey} {
			if v != "" {
				set++
			}
		}
		if set != 0 && (set != 5 || !strings.HasPrefix(d.DeviceAdminURL, "https://") || !strings.HasPrefix(d.DeviceAdminHTUBase, "https://")) {
			errs = append(errs, errors.New("BLACKBOX_DEVICE_ADMIN_*: set all five (https URLs, CA, client cert and key) or none"))
		}
		if v := opt("BLACKBOX_TDF_KAS_URLS"); v != "" {
			d.TDFKASURLs = list(v)
		}
		if v := opt("BLACKBOX_UPLOAD_MAX_BYTES"); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil || n < 1 || n > 1<<30 {
				errs = append(errs, errors.New("BLACKBOX_UPLOAD_MAX_BYTES must be in [1, 1 GiB]"))
			}
			d.UploadMaxBytes = n
		}
		if d.ObjectStoreBucket != "" && (d.ObjectStoreCredentialsFile == "" || len(d.TDFKASURLs) == 0) {
			errs = append(errs, errors.New("BLACKBOX_OBJECT_STORE_BUCKET needs BLACKBOX_OBJECT_STORE_CREDENTIALS_FILE and BLACKBOX_TDF_KAS_URLS"))
		}
		if d.ObjectStoreEndpoint != "" && c.Env != EnvDev && !strings.HasPrefix(d.ObjectStoreEndpoint, "https://") {
			errs = append(errs, errors.New("BLACKBOX_OBJECT_STORE_ENDPOINT must be https outside dev"))
		}
		d.SupKillDSN, _ = lookup("BLACKBOX_SUP_KILL_DSN")
		d.SupAuditDSN, _ = lookup("BLACKBOX_SUP_AUDIT_DSN")
		d.SupKillDSN, d.SupAuditDSN = strings.TrimSpace(d.SupKillDSN), strings.TrimSpace(d.SupAuditDSN)
		dpop, _ := lookup("BLACKBOX_DPOP") // unset = disabled (dev only: refused outside dev below)
		switch v := strings.TrimSpace(dpop); v {
		case "required":
			d.DPoPRequired = true
			d.PublicURL = req("BLACKBOX_PUBLIC_URL")
		case "disabled-dev-only", "":
		default:
			errs = append(errs, errors.New("BLACKBOX_DPOP must be required|disabled-dev-only"))
		}
		errs = append(errs, checkDataPool(c.Env, d))
		c.DataPool = d
	default:
		errs = append(errs, errors.New("BLACKBOX_DATAPOOL must be enabled|disabled"))
	}
	return c, errors.Join(errs...)
}

// allAddrs: the address binds every interface (empty host, 0.0.0.0, ::).
func allAddrs(addr string) bool {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	ip := net.ParseIP(host)
	return host == "" || (ip != nil && ip.IsUnspecified())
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

func checkDataPool(env Env, d *DataPool) error {
	var errs []error
	if d.OIDCIssuer != "" {
		u, err := url.Parse(d.OIDCIssuer)
		switch {
		case err != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "":
			errs = append(errs, errors.New("BLACKBOX_OIDC_ISSUER must be an absolute URL"))
		case u.Scheme != "https" && !(env == EnvDev && u.Scheme == "http"):
			errs = append(errs, errors.New("BLACKBOX_OIDC_ISSUER must be https outside dev"))
		}
	}
	if len(d.AllowedAZP) == 0 && d.OIDCAudience != "" {
		errs = append(errs, errors.New("BLACKBOX_OIDC_ALLOWED_AZP must list at least one client"))
	}
	if d.PGDSN != "" && env != EnvDev && pgtls.VerifyFull(d.PGDSN) != nil {
		errs = append(errs, errors.New("BLACKBOX_PG_DSN must use sslmode=verify-full outside dev"))
	}
	if d.LedgerDSN != "" && env != EnvDev && pgtls.VerifyFull(d.LedgerDSN) != nil {
		errs = append(errs, errors.New("BLACKBOX_LEDGER_DSN must use sslmode=verify-full outside dev"))
	}
	for k, v := range map[string]string{"BLACKBOX_SUP_KILL_DSN": d.SupKillDSN, "BLACKBOX_SUP_AUDIT_DSN": d.SupAuditDSN} {
		if v != "" && env != EnvDev && !strings.Contains(v, "sslmode=verify-full") {
			errs = append(errs, errors.New(k+" must use sslmode=verify-full outside dev"))
		}
	}
	if !d.DPoPRequired && env != EnvDev {
		errs = append(errs, errors.New("BLACKBOX_DPOP=required outside dev (sender-constrained tokens)"))
	}
	if d.PublicURL != "" {
		u, err := url.Parse(d.PublicURL)
		if err != nil || u.Host == "" || u.Path != "" || u.RawQuery != "" || (u.Scheme != "https" && !(env == EnvDev && u.Scheme == "http")) {
			errs = append(errs, errors.New("BLACKBOX_PUBLIC_URL must be an origin (https outside dev), no path"))
		}
	}
	if (d.WebDir == "") != (d.WebClientID == "") {
		errs = append(errs, errors.New("BLACKBOX_WEB_DIR and BLACKBOX_WEB_OIDC_CLIENT_ID go together"))
	} else if d.WebClientID != "" && !slices.Contains(d.AllowedAZP, d.WebClientID) {
		errs = append(errs, errors.New("BLACKBOX_WEB_OIDC_CLIENT_ID must be one of BLACKBOX_OIDC_ALLOWED_AZP"))
	}
	return errors.Join(errs...)
}
