// Package gateway is the BLACKBOX KAS gateway (ADR-0006, proposed): the BLACKBOX
// authorization layer in front of an unmodified upstream OpenTDF KAS.
//
// Trust design. Upstream KAS is configured to trust exactly one token issuer: this
// gateway. It does not trust the user IdP. The gateway's signing key and its DPoP key
// exist only in gateway memory. Therefore nothing a client holds (an IdP token, its own
// DPoP key, a captured request) is accepted by KAS directly; a key release requires a
// gateway-minted token bound to the gateway's DPoP key, and the gateway mints one only
// after its own checks pass. Network isolation is defence in depth, not the control.
//
// For POST /kas.AccessService/Rewrap the gateway:
//  1. authenticates the user: IdP access token (issuer, audience, signature, expiry) that is
//     DPoP-bound, plus a valid DPoP proof for this URL from the bound key (jti replay cache);
//  2. verifies the Signed Request Token (SRT) signature with the same DPoP key and applies
//     profile.CheckPolicy to every embedded policy (tenant attribute required, no
//     attribute-less policy, no dissem, no foreign attributes, one tenant per request);
//  3. checks the grant store (revocation-aware) for subject x tenant;
//  4. mints a 60 s KAS token (sub, tenant, cnf.jkt = gateway DPoP key), re-signs the SRT
//     with the gateway DPoP key (v2 request content unchanged, so the client's ephemeral public
//     key still receives the wrapped key: the gateway never sees the DEK; deprecated v1
//     duplicate fields are checked and dropped), creates a fresh
//     DPoP proof, and forwards;
//  5. audits every decision; a release that cannot be audited is not delivered.
//
// Upstream KAS then independently verifies the KAS token, the DPoP proof, the SRT
// signature, the policy binding (HMAC with the DEK share) and the ABAC decision.
package gateway

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jwt"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/audit"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/errs"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/grants"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/tokens"
)

const (
	rewrapPath    = "/kas.AccessService/Rewrap"
	tokenPath     = "/bb/v1/admin-token"
	grantsPath    = "/bb/v1/grants"
	maxBodyBytes  = 1 << 20
	kasTokenTTL   = 60 * time.Second
	adminTokenTTL = 300 * time.Second
	proofMaxAge   = 60 * time.Second
	// AdminRole is the IdP realm role required for the admin endpoints.
	AdminRole = "bb-grant-admin"
	// AdminClient is the only IdP client allowed to use the admin endpoints.
	AdminClient = "bb-ent-admin"
)

// exact routes forwarded without inspection (besides method). Upstream treats these as public.
var passthrough = map[string]string{
	"/.well-known/opentdf-configuration":                                 http.MethodGet,
	"/wellknownconfiguration.WellKnownService/GetWellKnownConfiguration": http.MethodPost,
	"/kas.AccessService/PublicKey":                                       http.MethodPost,
	"/kas/v2/kas_public_key":                                             http.MethodGet,
	"/healthz":                                                           http.MethodGet,
	"/grpc.health.v1.Health/Check":                                       http.MethodPost,
}

// adminPrefix routes are the upstream policy administration API. They need a gateway-issued
// admin token (only minted for the admin service account), and upstream enforces its own
// admin role. In the product they belong on a separate admin network.
const adminPrefix = "/policy."

// Config configures a Gateway.
type Config struct {
	PublicURL string // client-visible base URL (DPoP htu of client proofs), e.g. http://localhost:18100
	Upstream  *url.URL
	Users     *tokens.Validator
	Issuer    *tokens.Issuer
	Grants    *grants.Store
	Sink      audit.Sink
	Log       *slog.Logger
}

type ctxKey int

const rewrapInfoKey ctxKey = 0

type rewrapInfo struct {
	corr     string
	actor    string
	policies []policyRef
}

type policyRef struct {
	reqID  string // request-local policy id, echoed by KAS in the response
	uuid   string // policy UUID from the policy body (audit target)
	tenant string
}

// Gateway is an http.Handler.
type Gateway struct {
	cfg    Config
	proxy  *httputil.ReverseProxy
	dpopK  jwk.Key // gateway's own DPoP key for the upstream hop (memory only)
	dpopTP string
	replay *dpop.Replay
}

// New builds a gateway.
func New(cfg Config) (*Gateway, error) {
	if cfg.PublicURL == "" || cfg.Upstream == nil || cfg.Users == nil || cfg.Issuer == nil || cfg.Grants == nil || cfg.Sink == nil || cfg.Log == nil {
		return nil, errors.New("gateway: incomplete configuration")
	}
	k, err := dpop.NewKey()
	if err != nil {
		return nil, err
	}
	tp, err := dpop.Thumbprint(k)
	if err != nil {
		return nil, err
	}
	g := &Gateway{cfg: cfg, dpopK: k, dpopTP: tp, replay: dpop.NewReplay()}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(cfg.Upstream)
			if pr.In.URL.Path != rewrapPath {
				// pass-through and admin calls carry the caller's own DPoP proof,
				// whose htu names the client-visible host.
				pr.Out.Host = pr.In.Host
			}
		},
		ModifyResponse: g.modifyResponse,
		ErrorHandler:   g.errorHandler,
	}
	return g, nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case path == tokens.DiscoveryPath && r.Method == http.MethodGet:
		g.cfg.Issuer.DiscoveryHandler(w, r)
	case path == tokens.JWKSPath && r.Method == http.MethodGet:
		g.cfg.Issuer.JWKSHandler(w, r)
	case path == rewrapPath && r.Method == http.MethodPost:
		g.rewrap(w, r)
	case path == tokenPath && r.Method == http.MethodPost:
		g.adminToken(w, r)
	case path == grantsPath && (r.Method == http.MethodPost || r.Method == http.MethodDelete):
		g.grants(w, r)
	case strings.HasPrefix(path, adminPrefix) && r.Method == http.MethodPost:
		g.proxy.ServeHTTP(w, r)
	default:
		if m, ok := passthrough[path]; ok {
			if r.Method != m {
				http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
				return
			}
			g.proxy.ServeHTTP(w, r)
			return
		}
		http.NotFound(w, r)
	}
}

// connectError writes a Connect-protocol unary error.
func connectError(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]string{"code": code, "message": msg})
}

// authenticate validates the DPoP-bound IdP token and the DPoP proof for this request.
func (g *Gateway) authenticate(r *http.Request) (*tokens.User, *dpop.Verified, error) {
	scheme, raw, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "DPoP") || raw == "" {
		return nil, nil, errors.New("DPoP authorization required")
	}
	if len(r.Header.Values("DPoP")) != 1 {
		return nil, nil, errors.New("exactly one DPoP proof required")
	}
	u, err := g.cfg.Users.Validate(r.Context(), raw)
	if err != nil {
		return nil, nil, err
	}
	v, err := dpop.Verify(r.Header.Get("DPoP"), r.Method, g.cfg.PublicURL+r.URL.Path, raw, u.JKT, proofMaxAge, g.replay)
	if err != nil {
		return nil, nil, err
	}
	return u, v, nil
}

func (g *Gateway) emit(ev audit.Event) error {
	if err := g.cfg.Sink.Emit(ev); err != nil {
		g.cfg.Log.Error("audit sink failed", "error", err)
		return err
	}
	return nil
}

func (g *Gateway) rewrap(w http.ResponseWriter, r *http.Request) {
	corr := audit.NewCorrelationID()
	actor := ""
	deny := func(status int, code, reason, tenant, rc string) {
		g.cfg.Log.Warn("rewrap refused by gateway", "reason", reason, "correlation_id", corr)
		_ = g.emit(audit.New(tenant, audit.Actor{Type: "user", ID: actor}, "key.release", audit.Target{Type: "policy", ID: audit.NilUUID}, "deny", rc, corr))
		connectError(w, status, code, "key release refused by BLACKBOX gateway")
	}
	forbid := func(reason, tenant string) {
		deny(http.StatusForbidden, "permission_denied", reason, tenant, errs.AccessDenied)
	}

	ct := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("Content-Type"), ";")[0]))
	if ct != "application/json" && ct != "application/proto" {
		forbid("unsupported content type", "")
		return
	}
	for _, h := range []string{"Content-Encoding", "Connect-Content-Encoding"} {
		if v := r.Header.Get(h); v != "" && v != "identity" {
			forbid("compressed request", "")
			return
		}
	}
	user, proof, err := g.authenticate(r)
	if err != nil {
		deny(http.StatusUnauthorized, "unauthenticated", "authentication: "+err.Error(), "", errs.AuthRequired)
		return
	}
	actor = user.Subject
	body, err := io.ReadAll(io.LimitReader(r.Body, maxBodyBytes+1))
	_ = r.Body.Close()
	if err != nil || len(body) > maxBodyBytes {
		forbid("body unreadable or too large", "")
		return
	}
	var req kaspb.RewrapRequest
	if ct == "application/json" {
		err = protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(body, &req)
	} else {
		err = proto.Unmarshal(body, &req)
	}
	if err != nil {
		forbid("request not decodable", "")
		return
	}
	rb, refs, err := inspectSRT(req.GetSignedRequestToken(), proof.Key)
	if err != nil {
		forbid(err.Error(), "")
		return
	}
	tenant := refs[0].tenant
	// The BLACKBOX authorization decision (revocation-aware).
	if !g.cfg.Grants.Allowed(user.Subject, tenant) {
		forbid("no active grant for subject on tenant", tenant)
		return
	}

	kasTok, err := g.cfg.Issuer.Mint(user.Subject, g.dpopTP, kasTokenTTL, map[string]any{
		"bb_tenant":          tenant,
		"bb_clearance":       "restricted",
		"preferred_username": user.Username,
		"realm_access":       map[string]any{"roles": []string{"opentdf-standard"}},
	})
	if err != nil {
		deny(http.StatusInternalServerError, "internal", "mint failed", tenant, errs.Internal)
		return
	}
	now := time.Now()
	srtTok, err := jwt.NewBuilder().Claim("requestBody", rb).IssuedAt(now).Expiration(now.Add(60 * time.Second)).Build()
	if err == nil {
		var signed []byte
		signed, err = jwt.Sign(srtTok, jwt.WithKey(jwa.ES256, g.dpopK))
		req.SignedRequestToken = string(signed)
	}
	if err != nil {
		deny(http.StatusInternalServerError, "internal", "SRT re-sign failed", tenant, errs.Internal)
		return
	}
	if ct == "application/json" {
		body, err = protojson.Marshal(&req)
	} else {
		body, err = proto.Marshal(&req)
	}
	if err != nil {
		deny(http.StatusInternalServerError, "internal", "re-encode failed", tenant, errs.Internal)
		return
	}
	upstreamURL := g.cfg.Upstream.Scheme + "://" + g.cfg.Upstream.Host + rewrapPath
	p, err := dpop.Proof(g.dpopK, http.MethodPost, upstreamURL, kasTok)
	if err != nil {
		deny(http.StatusInternalServerError, "internal", "proof failed", tenant, errs.Internal)
		return
	}
	out := r.Clone(r.Context())
	out.Header.Set("Authorization", "DPoP "+kasTok)
	out.Header.Set("DPoP", p)
	out.Header.Del("Cookie")
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	out.Header.Set("Content-Length", strconv.Itoa(len(body)))
	ctx := context.WithValue(r.Context(), rewrapInfoKey, &rewrapInfo{corr: corr, actor: actor, policies: refs})
	g.proxy.ServeHTTP(w, out.WithContext(ctx))
}

// inspectSRT verifies the SRT signature with the client's DPoP key, decodes requestBody
// exactly as upstream KAS does, and applies the BLACKBOX policy check to every policy.
// It returns the unchanged requestBody string.
func inspectSRT(srt string, key jwk.Key) (string, []policyRef, error) {
	var alg jwa.SignatureAlgorithm
	switch key.KeyType() {
	case "EC":
		alg = jwa.ES256
	case "RSA":
		alg = jwa.RS256
	default:
		return "", nil, errors.New("unsupported SRT key type")
	}
	if a, ok := key.Algorithm().(jwa.SignatureAlgorithm); ok && a != "" {
		alg = a
	}
	tok, err := jwt.Parse([]byte(srt), jwt.WithKey(alg, key), jwt.WithValidate(true), jwt.WithAcceptableSkew(5*time.Second))
	if err != nil {
		return "", nil, errors.New("SRT signature or validity invalid")
	}
	v, ok := tok.Get("requestBody")
	if !ok {
		return "", nil, errors.New("SRT has no requestBody")
	}
	rb, ok := v.(string)
	if !ok {
		return "", nil, errors.New("SRT requestBody not a string")
	}
	var u kaspb.UnsignedRewrapRequest
	if err := protojson.Unmarshal([]byte(rb), &u); err != nil {
		// Strict here (unknown fields refused): anything upstream would silently drop is refused.
		return "", nil, errors.New("SRT requestBody not decodable")
	}
	if len(u.GetRequests()) == 0 {
		return "", nil, errors.New("legacy v1 or empty rewrap request")
	}
	// SDK v0.36 duplicates a single KAO into the deprecated v1 fields. Upstream ignores them
	// when v2 requests are present; we require them to match exactly and then drop them, so
	// KAS receives a v2-only body (re-signed below).
	if u.GetKeyAccess() != nil || u.GetPolicy() != "" || u.GetAlgorithm() != "" { //nolint:staticcheck // inspecting deprecated fields on purpose
		r0 := u.GetRequests()
		if len(r0) != 1 || len(r0[0].GetKeyAccessObjects()) != 1 ||
			u.GetPolicy() != r0[0].GetPolicy().GetBody() || u.GetAlgorithm() != r0[0].GetAlgorithm() || //nolint:staticcheck
			!proto.Equal(u.GetKeyAccess(), r0[0].GetKeyAccessObjects()[0].GetKeyAccessObject()) { //nolint:staticcheck
			return "", nil, errors.New("legacy fields disagree with v2 request")
		}
		u.KeyAccess, u.Policy, u.Algorithm = nil, "", "" //nolint:staticcheck
		nb, err := protojson.Marshal(&u)
		if err != nil {
			return "", nil, errors.New("request body re-encode failed")
		}
		rb = string(nb)
	}
	var refs []policyRef
	tenant := ""
	for _, pr := range u.GetRequests() {
		p := pr.GetPolicy()
		if p == nil {
			return "", nil, errors.New("request without policy")
		}
		d, err := profile.CheckPolicyB64(p.GetBody())
		if err != nil {
			return "", nil, err
		}
		if tenant != "" && d.Tenant != tenant {
			return "", nil, errors.New("mixed tenants in one request")
		}
		tenant = d.Tenant
		refs = append(refs, policyRef{reqID: p.GetId(), uuid: policyUUID(p.GetBody()), tenant: d.Tenant})
	}
	return rb, refs, nil
}

func policyUUID(b64 string) string {
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return ""
	}
	var p profile.Policy
	_ = json.Unmarshal(raw, &p)
	return p.UUID
}

// adminUser authenticates an admin endpoint caller: the admin service account with the admin role.
func (g *Gateway) adminUser(r *http.Request) (*tokens.User, error) {
	u, _, err := g.authenticate(r)
	if err != nil {
		return nil, err
	}
	if u.ClientID != AdminClient || !u.HasRole(AdminRole) {
		return nil, errors.New("not the admin service account")
	}
	return u, nil
}

// adminToken exchanges the admin service account's IdP token for a gateway token that
// upstream accepts for the policy API (role opentdf-admin), bound to the caller's DPoP key.
func (g *Gateway) adminToken(w http.ResponseWriter, r *http.Request) {
	u, err := g.adminUser(r)
	if err != nil {
		g.cfg.Log.Warn("admin token refused", "error", err)
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	tok, err := g.cfg.Issuer.Mint(u.Subject, u.JKT, adminTokenTTL, map[string]any{
		"preferred_username": "service-account-" + AdminClient,
		"realm_access":       map[string]any{"roles": []string{"opentdf-admin"}},
	})
	if err != nil {
		http.Error(w, "internal", http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"access_token": tok, "token_type": "DPoP", "expires_in": int(adminTokenTTL.Seconds())})
}

// grants handles POST (grant) and DELETE (revoke) of {"subject","tenant"}.
func (g *Gateway) grants(w http.ResponseWriter, r *http.Request) {
	corr := audit.NewCorrelationID()
	u, err := g.adminUser(r)
	if err != nil {
		g.cfg.Log.Warn("grant admin refused", "error", err)
		http.Error(w, "unauthenticated", http.StatusUnauthorized)
		return
	}
	var in struct {
		Subject string `json:"subject"`
		Tenant  string `json:"tenant"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4096)).Decode(&in); err != nil || !profile.ValidTenant(in.Subject) || !profile.ValidTenant(in.Tenant) {
		http.Error(w, "subject and tenant must be lowercase UUIDs", http.StatusBadRequest)
		return
	}
	action, n := "grant.create", 0
	if r.Method == http.MethodPost {
		var created bool
		created, err = g.cfg.Grants.Grant(in.Subject, in.Tenant)
		if created {
			n = 1
		}
	} else {
		action = "grant.revoke"
		n, err = g.cfg.Grants.Revoke(in.Subject, in.Tenant)
	}
	if err != nil {
		http.Error(w, "grant store unavailable", http.StatusServiceUnavailable)
		return
	}
	if err := g.emit(audit.New(in.Tenant, audit.Actor{Type: "service_account", ID: u.Subject}, action, audit.Target{Type: "user", ID: in.Subject}, "allow", "", corr)); err != nil {
		http.Error(w, "audit unavailable", http.StatusServiceUnavailable)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{"action": action, "changed": n})
}

func (g *Gateway) modifyResponse(resp *http.Response) error {
	info, _ := resp.Request.Context().Value(rewrapInfoKey).(*rewrapInfo)
	if info == nil {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 4*maxBodyBytes))
	_ = resp.Body.Close()
	if err != nil {
		return err
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	permits := map[string]bool{}
	if resp.StatusCode == http.StatusOK {
		var rr kaspb.RewrapResponse
		ct := strings.ToLower(resp.Header.Get("Content-Type"))
		if strings.HasPrefix(ct, "application/proto") {
			err = proto.Unmarshal(body, &rr)
		} else {
			err = protojson.UnmarshalOptions{DiscardUnknown: true}.Unmarshal(body, &rr)
		}
		if err == nil {
			for _, pr := range rr.GetResponses() {
				ok := len(pr.GetResults()) > 0
				for _, kr := range pr.GetResults() {
					ok = ok && kr.GetStatus() == "permit"
				}
				permits[pr.GetPolicyId()] = ok
			}
		}
	}
	reason := errs.AccessDenied
	switch {
	case resp.StatusCode == http.StatusUnauthorized:
		reason = errs.AuthRequired
	case resp.StatusCode >= 500:
		reason = errs.DependencyUnavailable
	}
	for _, p := range info.policies {
		decision, rc := "deny", reason
		if permits[p.reqID] {
			decision, rc = "allow", ""
		}
		ev := audit.New(p.tenant, audit.Actor{Type: "user", ID: info.actor}, "key.release", audit.Target{Type: "policy", ID: p.uuid}, decision, rc, info.corr)
		if err := g.cfg.Sink.Emit(ev); err != nil {
			// Fail closed: a key release that cannot be audited is not delivered.
			return errors.New("audit sink unavailable")
		}
	}
	return nil
}

func (g *Gateway) errorHandler(w http.ResponseWriter, r *http.Request, err error) {
	if info, _ := r.Context().Value(rewrapInfoKey).(*rewrapInfo); info != nil {
		for _, p := range info.policies {
			_ = g.cfg.Sink.Emit(audit.New(p.tenant, audit.Actor{Type: "user", ID: info.actor}, "key.release", audit.Target{Type: "policy", ID: p.uuid}, "deny", errs.DependencyUnavailable, info.corr))
		}
	}
	g.cfg.Log.Warn("upstream error", "path", r.URL.Path, "error", err)
	connectError(w, http.StatusBadGateway, "unavailable", "upstream unavailable")
}
