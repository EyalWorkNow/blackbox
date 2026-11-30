// Package gateway is the BLACKBOX KAS gateway (ADR-0006, ADR-0011): the BLACKBOX
// authorization pre-filter in front of an unmodified upstream OpenTDF KAS.
//
// Trust design (ADR-0011). Upstream KAS trusts exactly one token issuer: the control-plane
// capability authority (bbkasdecide), NOT this gateway. The gateway holds no token-signing
// key. A key release needs a capability that the control plane mints only after verifying
// the END USER's IdP token and DPoP proof itself; the capability is bound to the user's
// DPoP key, so KAS also requires a DPoP proof and a Signed Request Token (SRT) from the
// user's key. A compromised gateway can therefore not mint KAS tokens, not use a
// capability it relays, and not redirect a wrapped key to its own ephemeral key.
//
// POST /bb/v1/kas-capability/{tenant}/{asset}: the gateway authenticates the user (IdP
// token, DPoP proof for this URL) as a pre-check and relays token + proof over mTLS to the
// control plane, which re-verifies both and decides (bb.access_allowed). The gateway never
// asserts the identity.
//
// POST /kas.AccessService/Rewrap (Authorization: DPoP <capability>) the gateway:
//  1. verifies the capability (control-plane JWKS, iss, aud, exp, cnf.jkt) and the user's
//     DPoP proof for this URL (jti replay cache);
//  2. verifies the SRT signature with the same user key and applies profile.CheckPolicy to
//     every embedded policy; the policy's tenant and asset must equal the capability's;
//  3. re-checks the control-plane decision at execution time (revocation inside the
//     capability lifetime is honoured by an honest gateway);
//  4. forwards the request UNCHANGED (same body, same SRT, same capability, same DPoP
//     proof; Host preserved so the proof's htu matches at KAS);
//  5. audits every decision; a release that cannot be audited is not delivered.
//
// Upstream KAS then independently verifies the capability, the DPoP proof, the SRT
// signature, the policy binding (HMAC with the DEK share) and the ABAC decision (the
// capability's bb_tenant/bb_asset claims against the policy attributes).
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
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/decision"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/errs"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/tokens"
)

const (
	rewrapPath   = "/kas.AccessService/Rewrap"
	tokenPath    = "/bb/v1/admin-token"
	capPrefix    = "/bb/v1/kas-capability/"
	enrollPrefix = "/bb/v1/device-enroll/"
	maxBodyBytes = 1 << 20
	proofMaxAge  = 60 * time.Second
	// AdminRole is the IdP realm role required for the admin endpoints.
	AdminRole = "bb-grant-admin"
	// AdminClient is the only IdP client allowed to use the admin endpoints.
	AdminClient = "bb-ent-admin"
	// PolicyAdminRole is the role a control-plane admin token carries (upstream opentdf-admin).
	PolicyAdminRole = "opentdf-admin"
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

// adminPrefix routes are the upstream policy administration API. The gateway forwards them
// only with a control-plane admin token (role opentdf-admin, minted only for the admin
// service account) and its DPoP proof; upstream enforces its own admin role as well. End-user
// capabilities are refused here, so users cannot enumerate attributes or subject mappings.
// In the product these routes belong on a separate admin network.
const adminPrefix = "/policy."

// Config configures a Gateway.
type Config struct {
	PublicURL string // client-visible base URL (DPoP htu of client proofs), e.g. https://localhost:18100
	Upstream  *url.URL
	Users     *tokens.Validator  // IdP access tokens (pre-check only; the control plane re-verifies)
	Caps      *tokens.Validator  // control-plane capabilities (the tokens KAS accepts)
	Decider   decision.Decider   // execution-time re-check (bb.access_allowed)
	Control   decision.Forwarder // relays end-user proofs to the capability authority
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
	asset  string
}

// Gateway is an http.Handler.
type Gateway struct {
	cfg    Config
	proxy  *httputil.ReverseProxy
	replay *dpop.Replay
}

// New builds a gateway.
func New(cfg Config) (*Gateway, error) {
	if cfg.PublicURL == "" || cfg.Upstream == nil || cfg.Users == nil || cfg.Caps == nil || cfg.Decider == nil || cfg.Control == nil || cfg.Sink == nil || cfg.Log == nil {
		return nil, errors.New("gateway: incomplete configuration")
	}
	g := &Gateway{cfg: cfg, replay: dpop.NewReplay()}
	g.proxy = &httputil.ReverseProxy{
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(cfg.Upstream)
			// Every forwarded call carries the caller's own DPoP proof, whose htu names
			// the client-visible host.
			pr.Out.Host = pr.In.Host
		},
		ModifyResponse: g.modifyResponse,
		ErrorHandler:   g.errorHandler,
	}
	return g, nil
}

func (g *Gateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path
	switch {
	case strings.HasPrefix(path, capPrefix) && r.Method == http.MethodPost:
		g.capability(w, r)
	case strings.HasPrefix(path, enrollPrefix) && r.Method == http.MethodPost:
		g.enroll(w, r)
	case path == rewrapPath && r.Method == http.MethodPost:
		g.rewrap(w, r)
	case path == tokenPath && r.Method == http.MethodPost:
		g.adminToken(w, r)
	case strings.HasPrefix(path, adminPrefix) && r.Method == http.MethodPost:
		if u, _, err := g.authenticate(r, g.cfg.Caps); err != nil || !u.HasRole(PolicyAdminRole) {
			g.cfg.Log.Warn("policy API refused: not a control-plane admin token", "path", path)
			connectError(w, http.StatusForbidden, "permission_denied", "policy API requires the admin service account")
			return
		}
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

// authenticate validates the DPoP-bound token (IdP token or capability, per v) and the DPoP proof for this request.
func (g *Gateway) authenticate(r *http.Request, v *tokens.Validator) (*tokens.User, *dpop.Verified, error) {
	scheme, raw, ok := strings.Cut(r.Header.Get("Authorization"), " ")
	if !ok || !strings.EqualFold(scheme, "DPoP") || raw == "" {
		return nil, nil, errors.New("DPoP authorization required")
	}
	if len(r.Header.Values("DPoP")) != 1 {
		return nil, nil, errors.New("exactly one DPoP proof required")
	}
	u, err := v.Validate(r.Context(), raw)
	if err != nil {
		return nil, nil, err
	}
	pv, err := dpop.Verify(r.Header.Get("DPoP"), r.Method, g.cfg.PublicURL+r.URL.Path, raw, u.JKT, u.Subject, proofMaxAge, g.replay)
	if err != nil {
		return nil, nil, err
	}
	return u, pv, nil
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
	user, proof, err := g.authenticate(r, g.cfg.Caps)
	if err != nil {
		deny(http.StatusUnauthorized, "unauthenticated", "capability: "+err.Error(), "", errs.AuthRequired)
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
	refs, err := inspectSRT(req.GetSignedRequestToken(), proof.Key)
	if err != nil {
		forbid(err.Error(), "")
		return
	}
	tenant, asset := refs[0].tenant, refs[0].asset
	if tenant != user.Tenant || asset != user.Asset {
		forbid("policy tenant/asset differ from the capability", tenant)
		return
	}
	// The BLACKBOX authorization decision: control plane, revocation-ledger aware, fail closed.
	// The control plane reads subject, tenant and asset from the capability it signed.
	ok, err := g.cfg.Decider.Allowed(r.Context(), user.Raw)
	switch {
	case errors.Is(err, decision.ErrPending):
		deny(http.StatusServiceUnavailable, "unavailable", "authorization state not reconciled", tenant, errs.DependencyUnavailable)
		return
	case err != nil:
		deny(http.StatusServiceUnavailable, "unavailable", "decision unavailable: "+err.Error(), tenant, errs.DependencyUnavailable)
		return
	case !ok:
		forbid("control plane denied key release", tenant)
		return
	}

	// Forwarded unchanged: the capability, the user's DPoP proof and the user-signed SRT.
	out := r.Clone(r.Context())
	out.Header.Del("Cookie")
	out.Body = io.NopCloser(bytes.NewReader(body))
	out.ContentLength = int64(len(body))
	out.Header.Set("Content-Length", strconv.Itoa(len(body)))
	ctx := context.WithValue(r.Context(), rewrapInfoKey, &rewrapInfo{corr: corr, actor: actor, policies: refs})
	g.proxy.ServeHTTP(w, out.WithContext(ctx))
}

// inspectSRT verifies the SRT signature with the client's DPoP key, decodes requestBody
// exactly as upstream KAS does, and applies the BLACKBOX policy check to every policy.
func inspectSRT(srt string, key jwk.Key) ([]policyRef, error) {
	var alg jwa.SignatureAlgorithm
	switch key.KeyType() {
	case "EC":
		alg = jwa.ES256
	case "RSA":
		alg = jwa.RS256
	default:
		return nil, errors.New("unsupported SRT key type")
	}
	if a, ok := key.Algorithm().(jwa.SignatureAlgorithm); ok && a != "" {
		alg = a
	}
	tok, err := jwt.Parse([]byte(srt), jwt.WithKey(alg, key), jwt.WithValidate(true), jwt.WithAcceptableSkew(5*time.Second))
	if err != nil {
		return nil, errors.New("SRT signature or validity invalid")
	}
	v, ok := tok.Get("requestBody")
	if !ok {
		return nil, errors.New("SRT has no requestBody")
	}
	rb, ok := v.(string)
	if !ok {
		return nil, errors.New("SRT requestBody not a string")
	}
	var u kaspb.UnsignedRewrapRequest
	if err := protojson.Unmarshal([]byte(rb), &u); err != nil {
		// Strict here (unknown fields refused): anything upstream would silently drop is refused.
		return nil, errors.New("SRT requestBody not decodable")
	}
	if len(u.GetRequests()) == 0 {
		return nil, errors.New("legacy v1 or empty rewrap request")
	}
	// SDK v0.36 duplicates a single KAO into the deprecated v1 fields. Upstream ignores them
	// when v2 requests are present; we require them to match exactly. The body is forwarded
	// unchanged (it is signed by the user's key, which the gateway does not hold).
	if u.GetKeyAccess() != nil || u.GetPolicy() != "" || u.GetAlgorithm() != "" { //nolint:staticcheck // inspecting deprecated fields on purpose
		r0 := u.GetRequests()
		if len(r0) != 1 || len(r0[0].GetKeyAccessObjects()) != 1 ||
			u.GetPolicy() != r0[0].GetPolicy().GetBody() || u.GetAlgorithm() != r0[0].GetAlgorithm() || //nolint:staticcheck
			!proto.Equal(u.GetKeyAccess(), r0[0].GetKeyAccessObjects()[0].GetKeyAccessObject()) { //nolint:staticcheck
			return nil, errors.New("legacy fields disagree with v2 request")
		}
	}
	var refs []policyRef
	tenant, asset := "", ""
	for _, pr := range u.GetRequests() {
		p := pr.GetPolicy()
		if p == nil {
			return nil, errors.New("request without policy")
		}
		d, err := profile.CheckPolicyB64(p.GetBody())
		if err != nil {
			return nil, err
		}
		if tenant != "" && (d.Tenant != tenant || d.Asset != asset) {
			return nil, errors.New("mixed tenants or assets in one request")
		}
		tenant, asset = d.Tenant, d.Asset
		refs = append(refs, policyRef{reqID: p.GetId(), uuid: policyUUID(p.GetBody()), tenant: d.Tenant, asset: d.Asset})
	}
	return refs, nil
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

// relay forwards the caller's IdP token and DPoP proof to a control-plane capability
// endpoint after the gateway's own pre-check, and returns the control plane's answer.
func (g *Gateway) relay(w http.ResponseWriter, r *http.Request, ctlPath, tenant, asset string) (int, bool, string) {
	return g.relayWith(w, r, ctlPath, map[string]any{"tenant": tenant, "asset": asset})
}

// relayWith is relay with arbitrary extra request fields (empty strings are omitted). It
// returns the control plane's status, whether it was 200, and the pre-checked subject.
func (g *Gateway) relayWith(w http.ResponseWriter, r *http.Request, ctlPath string, extra map[string]any) (int, bool, string) {
	code, _, ok, sub := g.relayBody(w, r, ctlPath, extra)
	return code, ok, sub
}

func (g *Gateway) relayBody(w http.ResponseWriter, r *http.Request, ctlPath string, extra map[string]any) (int, []byte, bool, string) {
	u, _, err := g.authenticate(r, g.cfg.Users)
	if err != nil {
		g.cfg.Log.Warn("capability request refused by gateway pre-check", "error", err)
		connectError(w, http.StatusUnauthorized, "unauthenticated", "authentication required")
		return http.StatusUnauthorized, nil, false, ""
	}
	_, raw, _ := strings.Cut(r.Header.Get("Authorization"), " ")
	in := map[string]any{"access_token": raw, "dpop": r.Header.Get("DPoP")}
	for k, v := range extra {
		if s, isStr := v.(string); !isStr || s != "" {
			in[k] = v
		}
	}
	code, body, err := g.cfg.Control.Forward(r.Context(), ctlPath, in)
	if err != nil {
		connectError(w, http.StatusServiceUnavailable, "unavailable", "control plane unavailable")
		return http.StatusServiceUnavailable, nil, false, u.Subject
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_, _ = w.Write(body)
	return code, body, code == http.StatusOK, u.Subject
}

// controlReason returns the control plane's denial reason when it is one of the bounded
// contract codes, else def.
func controlReason(body []byte, def string) string {
	var v struct {
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(body, &v)
	switch v.Reason {
	case errs.AccessRevoked, errs.PolicyExpired, errs.DeviceNotEnrolled, errs.DeviceUnapproved, errs.DeviceRevoked:
		return v.Reason
	}
	return def
}

// enroll relays POST /bb/v1/device-enroll/{tenant} {"public_jwk":{...}} to the control
// plane, which verifies the user's proof itself and registers the proof key as a PENDING
// device. The gateway adds nothing the control plane trusts.
func (g *Gateway) enroll(w http.ResponseWriter, r *http.Request) {
	tenant := strings.TrimPrefix(r.URL.Path, enrollPrefix)
	if !profile.ValidTenant(tenant) {
		connectError(w, http.StatusBadRequest, "invalid_argument", "tenant must be a lowercase UUID")
		return
	}
	var in struct {
		PublicJWK json.RawMessage `json:"public_jwk"`
	}
	dec := json.NewDecoder(io.LimitReader(r.Body, 8<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&in); err != nil || len(in.PublicJWK) == 0 {
		connectError(w, http.StatusBadRequest, "invalid_argument", "public_jwk required")
		return
	}
	corr := audit.NewCorrelationID()
	code, body, ok, actor := g.relayBody(w, r, "/v1/devices/enroll", map[string]any{"tenant": tenant, "public_jwk": in.PublicJWK})
	decision, rc := "allow", ""
	if !ok {
		decision, rc = "deny", controlReason(body, errs.AccessDenied)
		switch code {
		case http.StatusUnauthorized:
			rc = errs.AuthRequired
		case http.StatusServiceUnavailable:
			rc = errs.DependencyUnavailable
		}
	}
	_ = g.emit(audit.New(tenant, audit.Actor{Type: "user", ID: actor}, "device.enroll", audit.Target{Type: "tenant", ID: tenant}, decision, rc, corr))
}

// capability relays POST /bb/v1/kas-capability/{tenant}/{asset} to the control plane.
func (g *Gateway) capability(w http.ResponseWriter, r *http.Request) {
	tenant, asset, ok := strings.Cut(strings.TrimPrefix(r.URL.Path, capPrefix), "/")
	if !ok || !profile.ValidTenant(tenant) || !profile.ValidTenant(asset) {
		connectError(w, http.StatusBadRequest, "invalid_argument", "tenant and asset must be lowercase UUIDs")
		return
	}
	corr := audit.NewCorrelationID()
	code, body, ok, actor := g.relayBody(w, r, "/v1/kas/capability", map[string]any{"tenant": tenant, "asset": asset})
	decision, rc := "allow", ""
	if !ok {
		decision, rc = "deny", controlReason(body, errs.AccessDenied)
		switch code {
		case http.StatusUnauthorized:
			rc = errs.AuthRequired
		case http.StatusServiceUnavailable:
			rc = errs.DependencyUnavailable
		}
	}
	_ = g.emit(audit.New(tenant, audit.Actor{Type: "user", ID: actor}, "key.capability", audit.Target{Type: "asset", ID: asset}, decision, rc, corr))
}

// adminToken relays the admin service account's proof; the control plane mints the
// policy-API token (role opentdf-admin) bound to the admin's DPoP key.
func (g *Gateway) adminToken(w http.ResponseWriter, r *http.Request) {
	g.relay(w, r, "/v1/kas/admin-token", "", "")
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
