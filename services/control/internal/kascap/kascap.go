// Package kascap is the control-plane key-release capability authority (ADR-0011).
//
// Upstream OpenTDF KAS trusts exactly one token issuer: this authority, not the KAS
// gateway. A KAS token ("capability") is minted only after the authority has verified,
// itself and independently of the gateway's assertions:
//
//   - the end user's IdP access token (signature against the IdP JWKS, iss, aud, exp,
//     sub) and that it is DPoP-bound (cnf.jkt, RFC 9449 §6);
//   - the user's DPoP proof for the exact request the user made to the gateway
//     (htm, htu naming the tenant and asset, ath = hash of that IdP token, iat window,
//     jti unseen by THIS authority, proof key thumbprint = cnf.jkt);
//   - the control-plane grant decision (bb.access_allowed) for that subject and asset.
//
// The capability is bound to the user's DPoP key (cnf.jkt = the user's key, never the
// gateway's), the subject, the tenant and the asset (claims KAS ABAC uses), a fresh jti
// and a short expiry. KAS then requires a DPoP proof and a Signed Request Token from that
// same key, so a party that holds the capability but not the user's private key (a
// compromised gateway) cannot use it, and cannot redirect the wrapped key to its own
// ephemeral key. Only standard mechanisms are used (JWS/JWT ES256 via lestrrat-go/jwx,
// RFC 9449 DPoP, RFC 7638 thumbprints); no custom cryptography.
package kascap

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwa"
	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/lestrrat-go/jwx/v2/jws"
	"github.com/lestrrat-go/jwx/v2/jwt"
)

// Paths on the PUBLIC (no client certificate) listener: only what KAS needs to verify capabilities.
const (
	DiscoveryPath = "/.well-known/openid-configuration"
	JWKSPath      = "/v1/kas/jwks"
	// CapabilityPath is the gateway path the user's DPoP proof must name: CapabilityPath/{tenant}/{asset}.
	CapabilityPath = "/bb/v1/kas-capability"
	// DeviceEnrollPath is the gateway path an enrollment proof must name: DeviceEnrollPath/{tenant}.
	DeviceEnrollPath = "/bb/v1/device-enroll"
	// AdminDevicesPath names the device administration endpoints in an administrator's DPoP
	// proof (htu = GatewayURL + AdminDevicesPath[/state]). The requests themselves go to the
	// control plane over the admin mTLS identity; the gateway does not serve this path.
	AdminDevicesPath = "/bb/v1/admin/devices"
	// AdminTokenPath is the gateway path the admin's DPoP proof must name.
	AdminTokenPath = "/bb/v1/admin-token"
	// AdminClient and AdminRole identify the policy-admin service account.
	AdminClient = "bb-ent-admin"
	AdminRole   = "bb-grant-admin"
)

var (
	// ErrAuth: the end-user proof (token or DPoP proof) did not verify. Always a deny.
	ErrAuth  = errors.New("kascap: end-user proof rejected")
	userAlgs = map[jwa.SignatureAlgorithm]bool{jwa.RS256: true, jwa.ES256: true, jwa.PS256: true}
	// proof algorithms: asymmetric only, never "none" or HMAC.
	proofAlgs = map[jwa.SignatureAlgorithm]bool{jwa.ES256: true, jwa.ES384: true, jwa.RS256: true, jwa.PS256: true}
)

// KeySet returns the IdP's current verification keys (jwk.Cache in production).
type KeySet func(ctx context.Context) (jwk.Set, error)

// Config configures an Authority.
type Config struct {
	IdPIssuer   string        // iss of user tokens
	IdPAudience string        // aud user tokens must carry (bb-gateway)
	Clients     []string      // azp allow-list for capability requests (end-user clients only)
	// Device administration ONLY (VerifyDeviceAdmin): an additional, SEPARATE
	// client allow-list and audience, e.g. the web console (azp bb-portal, aud
	// bb-control) whose state changes control relays. Never consulted for
	// capability (key-release) requests. Empty: device administration accepts
	// the end-user list above only.
	AdminClients  []string
	AdminAudience string
	IdPKeys     KeySet        // IdP JWKS
	GatewayURL  string        // client-visible gateway base URL: the htu origin of user proofs
	Issuer      string        // iss of capabilities = the issuer KAS is configured to trust
	Audience    string        // aud of capabilities (bb-kas)
	TTL         time.Duration // capability lifetime
	ProofMaxAge time.Duration // DPoP proof iat window
	Skew        time.Duration
}

// User is a verified end user (token + proof).
type User struct {
	Subject  string
	Username string
	ClientID string
	JKT      string // thumbprint of the user's DPoP key (cnf.jkt == proof key)
	Roles    []string

	proofJTI string    // recorded by Commit, after the decision
	proofExp time.Time // replay-cache expiry of that jti
}

// Authority verifies end-user proofs and mints capabilities. Its signing key exists only in
// this process (regenerated at start); KAS fetches the public half from JWKSHandler.
type Authority struct {
	cfg    Config
	key    jwk.Key
	pub    jwk.Set
	replay *Replay
	now    func() time.Time
}

// New validates cfg and creates a fresh ES256 signing key.
func New(cfg Config) (*Authority, error) {
	if cfg.IdPIssuer == "" || cfg.IdPAudience == "" || len(cfg.Clients) == 0 || slices.Contains(cfg.Clients, "") || cfg.IdPKeys == nil || cfg.GatewayURL == "" || cfg.Issuer == "" || cfg.Audience == "" ||
		cfg.TTL <= 0 || cfg.TTL > 5*time.Minute || cfg.ProofMaxAge <= 0 || strings.HasSuffix(cfg.Issuer, "/") || strings.HasSuffix(cfg.GatewayURL, "/") ||
		slices.Contains(cfg.AdminClients, "") || (len(cfg.AdminClients) > 0) != (cfg.AdminAudience != "") {
		return nil, errors.New("kascap: incomplete or invalid configuration")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	k, err := jwk.FromRaw(priv)
	if err != nil {
		return nil, err
	}
	pubk, err := jwk.PublicKeyOf(k)
	if err != nil {
		return nil, err
	}
	tp, err := pubk.Thumbprint(crypto.SHA256)
	if err != nil {
		return nil, err
	}
	kid := base64.RawURLEncoding.EncodeToString(tp)[:16]
	for _, x := range []jwk.Key{k, pubk} {
		_ = x.Set(jwk.KeyIDKey, kid)
		_ = x.Set(jwk.AlgorithmKey, jwa.ES256)
		_ = x.Set(jwk.KeyUsageKey, "sig")
	}
	set := jwk.NewSet()
	_ = set.AddKey(pubk)
	return &Authority{cfg: cfg, key: k, pub: set, replay: NewReplay(), now: time.Now}, nil
}

// VerifyUser verifies the user's IdP access token (azp in the end-user client allow-list)
// and the user's DPoP proof for POST {GatewayURL}{path}. Every failure is ErrAuth.
func (a *Authority) VerifyUser(ctx context.Context, token, proof, path string) (*User, error) {
	return a.verifyUser(ctx, token, proof, http.MethodPost, path, a.cfg.Clients)
}

// VerifyUserMethod is VerifyUser for a proof over method + {GatewayURL}{path}.
func (a *Authority) VerifyUserMethod(ctx context.Context, token, proof, method, path string) (*User, error) {
	return a.verifyUser(ctx, token, proof, method, path, a.cfg.Clients)
}

// VerifyDeviceAdmin verifies an administrator's token + proof for a device
// administration request (method + {GatewayURL}{path}): a token of the
// end-user clients (aud IdPAudience), or of the separate device-admin clients
// (aud AdminAudience). The capability path (VerifyUser) never accepts the latter.
func (a *Authority) VerifyDeviceAdmin(ctx context.Context, token, proof, method, path string) (*User, error) {
	u, err := a.verifyUser(ctx, token, proof, method, path, a.cfg.Clients)
	if err == nil || len(a.cfg.AdminClients) == 0 {
		return u, err
	}
	return a.verifyUserAud(ctx, token, proof, method, path, a.cfg.AdminClients, a.cfg.AdminAudience)
}

// VerifyAdmin is VerifyUser for the policy-admin service account (azp bb-ent-admin only).
func (a *Authority) VerifyAdmin(ctx context.Context, token, proof string) (*User, error) {
	return a.verifyUser(ctx, token, proof, http.MethodPost, AdminTokenPath, []string{AdminClient})
}

func (a *Authority) verifyUser(ctx context.Context, token, proof, method, path string, clients []string) (*User, error) {
	return a.verifyUserAud(ctx, token, proof, method, path, clients, a.cfg.IdPAudience)
}

func (a *Authority) verifyUserAud(ctx context.Context, token, proof, method, path string, clients []string, aud string) (*User, error) {
	u, err := a.verifyToken(ctx, token, aud)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuth, err)
	}
	if !slices.Contains(clients, u.ClientID) {
		return nil, fmt.Errorf("%w: client %q not allowed here", ErrAuth, u.ClientID)
	}
	jti, exp, err := a.verifyProof(proof, method, a.cfg.GatewayURL+path, token, u.JKT)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrAuth, err)
	}
	u.proofJTI, u.proofExp = jti, exp
	return u, nil
}

// Commit records the verified proof's jti for u. Callers invoke it only AFTER the grant
// decision passed and before anything is released, so denied or failed requests never
// occupy the replay cache; a concurrent second use of the same proof fails here.
func (a *Authority) Commit(u *User) error {
	if u == nil || u.proofJTI == "" {
		return fmt.Errorf("%w: no verified proof", ErrAuth)
	}
	if err := a.replay.Use(u.Subject, u.JKT, u.proofJTI, u.proofExp, a.now()); err != nil {
		return fmt.Errorf("%w: DPoP proof refused: %v", ErrAuth, err)
	}
	return nil
}

func (a *Authority) verifyToken(ctx context.Context, raw, aud string) (*User, error) {
	msg, err := jws.Parse([]byte(raw))
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, errors.New("token not a single-signature JWS")
	}
	if alg := msg.Signatures()[0].ProtectedHeaders().Algorithm(); !userAlgs[alg] {
		return nil, fmt.Errorf("token alg %q not allowed", alg)
	}
	set, err := a.cfg.IdPKeys(ctx)
	if err != nil {
		return nil, fmt.Errorf("IdP JWKS unavailable: %w", err)
	}
	tok, err := jwt.Parse([]byte(raw),
		jwt.WithKeySet(set, jws.WithInferAlgorithmFromKey(true)),
		jwt.WithValidate(true),
		jwt.WithClock(jwt.ClockFunc(a.now)),
		jwt.WithIssuer(a.cfg.IdPIssuer),
		jwt.WithAudience(aud),
		jwt.WithAcceptableSkew(a.cfg.Skew),
		jwt.WithRequiredClaim(jwt.ExpirationKey),
		jwt.WithRequiredClaim(jwt.SubjectKey),
	)
	if err != nil {
		return nil, fmt.Errorf("token rejected: %w", err)
	}
	u := &User{Subject: tok.Subject()}
	str := func(k string) string {
		v, _ := tok.Get(k)
		s, _ := v.(string)
		return s
	}
	u.Username, u.ClientID = str("preferred_username"), str("azp")
	if c, ok := tok.Get("cnf"); ok {
		if m, ok := c.(map[string]any); ok {
			u.JKT, _ = m["jkt"].(string)
		}
	}
	if ra, ok := tok.Get("realm_access"); ok {
		if m, ok := ra.(map[string]any); ok {
			if rs, ok := m["roles"].([]any); ok {
				for _, r := range rs {
					if s, ok := r.(string); ok {
						u.Roles = append(u.Roles, s)
					}
				}
			}
		}
	}
	if u.JKT == "" {
		return nil, errors.New("token is not DPoP-bound (no cnf.jkt)")
	}
	return u, nil
}

// verifyProof checks an RFC 9449 proof: typ, asymmetric alg, embedded public JWK,
// signature, htm, htu (normalized, no query/fragment), iat window, ath, jwk thumbprint
// == wantJKT, and a jti this authority has not recorded (replay; recording is Commit's job).
// It returns the jti and its replay-cache expiry.
func (a *Authority) verifyProof(proof, method, target, accessToken, wantJKT string) (string, time.Time, error) {
	jti, exp, err := a.checkProof(proof, method, target, accessToken, wantJKT)
	if err != nil {
		return "", time.Time{}, err
	}
	if a.replay.Seen(wantJKT, jti, a.now()) {
		return "", time.Time{}, fmt.Errorf("DPoP proof refused: %w", ErrReplayed)
	}
	return jti, exp, nil
}

func (a *Authority) checkProof(proof, method, target, accessToken, wantJKT string) (string, time.Time, error) {
	return CheckProof(proof, method, target, accessToken, wantJKT, a.now(), a.cfg.ProofMaxAge, a.cfg.Skew)
}

// CheckProof verifies an RFC 9449 DPoP proof for (method, target) bound to
// accessToken (ath) and to the key thumbprint wantJKT (the token's cnf.jkt).
// It returns the proof's jti and the time until which it must be remembered
// for replay detection. It does NOT check replay (callers use Replay).
func CheckProof(proof, method, target, accessToken, wantJKT string, now time.Time, maxAge, skew time.Duration) (string, time.Time, error) {
	if proof == "" {
		return "", time.Time{}, errors.New("missing DPoP proof")
	}
	msg, err := jws.Parse([]byte(proof))
	if err != nil || len(msg.Signatures()) != 1 {
		return "", time.Time{}, errors.New("DPoP proof not a single-signature JWS")
	}
	h := msg.Signatures()[0].ProtectedHeaders()
	if h.Type() != "dpop+jwt" {
		return "", time.Time{}, errors.New("DPoP proof typ must be dpop+jwt")
	}
	alg := h.Algorithm()
	if !proofAlgs[alg] {
		return "", time.Time{}, fmt.Errorf("DPoP proof alg %q not allowed", alg)
	}
	pub := h.JWK()
	if pub == nil {
		return "", time.Time{}, errors.New("DPoP proof has no jwk header")
	}
	if ak, ok := pub.(jwk.AsymmetricKey); !ok || ak.IsPrivate() {
		return "", time.Time{}, errors.New("DPoP proof jwk must be an asymmetric public key")
	}
	tok, err := jwt.Parse([]byte(proof), jwt.WithKey(alg, pub), jwt.WithValidate(false))
	if err != nil {
		return "", time.Time{}, errors.New("DPoP proof signature invalid")
	}
	if v, _ := tok.Get("htm"); v != method {
		return "", time.Time{}, errors.New("DPoP proof htm mismatch")
	}
	hv, _ := tok.Get("htu")
	hs, _ := hv.(string)
	got, err1 := normalizeURL(hs)
	want, err2 := normalizeURL(target)
	if err1 != nil || err2 != nil || got != want {
		return "", time.Time{}, errors.New("DPoP proof htu mismatch (proof is for another request or asset)")
	}
	iat := tok.IssuedAt()
	if iat.IsZero() || now.Sub(iat) > maxAge || iat.Sub(now) > skew {
		return "", time.Time{}, errors.New("DPoP proof iat outside window (expired or future)")
	}
	if v, _ := tok.Get("ath"); v != ath(accessToken) {
		return "", time.Time{}, errors.New("DPoP proof ath mismatch")
	}
	tp, err := pub.Thumbprint(crypto.SHA256)
	if err != nil || wantJKT == "" || base64.RawURLEncoding.EncodeToString(tp) != wantJKT {
		return "", time.Time{}, errors.New("DPoP key does not match token cnf.jkt")
	}
	if tok.JwtID() == "" {
		return "", time.Time{}, errors.New("DPoP proof jti missing")
	}
	return tok.JwtID(), iat.Add(maxAge + skew), nil
}

// MintKAS returns a capability for u on (tenant, asset), bound to u's DPoP key, and its jti.
// clearance is the asset's classification from the control-plane DB, so KAS's
// classification ABAC compares the container's classification with the registered one.
// No roles and no username: KAS authorizes Rewrap for role-less tokens (casbin
// role:unknown) and nothing else, so a capability cannot read the policy API, and no
// user-chosen string can collide with a casbin subject.
func (a *Authority) MintKAS(u *User, tenant, asset, clearance string) (string, string, error) {
	if !slices.Contains(Classifications, clearance) {
		return "", "", fmt.Errorf("kascap: unknown classification %q", clearance)
	}
	return a.mint(u, a.cfg.TTL, map[string]any{
		"bb_tenant":    tenant,
		"bb_asset":     asset,
		"bb_clearance": clearance,
	})
}

// Classifications are the control-plane classification levels (bb.assets.classification).
var Classifications = []string{"public", "internal", "confidential", "restricted"}

// Capability is a verified capability (for the execution-time re-check). JKT is the
// thumbprint of the DPoP key it is bound to (cnf.jkt), i.e. the device key.
type Capability struct{ Subject, Tenant, Asset, JKT string }

// VerifyCapability verifies a capability this authority minted (signature, iss, aud,
// exp/nbf) and returns its subject, tenant and asset.
func (a *Authority) VerifyCapability(raw string) (*Capability, error) {
	tok, err := jwt.Parse([]byte(raw), jwt.WithKeySet(a.pub, jws.WithInferAlgorithmFromKey(true)), jwt.WithValidate(true),
		jwt.WithClock(jwt.ClockFunc(a.now)), jwt.WithIssuer(a.cfg.Issuer), jwt.WithAudience(a.cfg.Audience),
		jwt.WithAcceptableSkew(a.cfg.Skew), jwt.WithRequiredClaim(jwt.ExpirationKey))
	if err != nil {
		return nil, fmt.Errorf("%w: capability: %v", ErrAuth, err)
	}
	c := &Capability{Subject: tok.Subject()}
	t, _ := tok.Get("bb_tenant")
	as, _ := tok.Get("bb_asset")
	c.Tenant, _ = t.(string)
	c.Asset, _ = as.(string)
	if cnf, ok := tok.Get("cnf"); ok {
		if m, ok := cnf.(map[string]any); ok {
			c.JKT, _ = m["jkt"].(string)
		}
	}
	if c.Subject == "" || c.Tenant == "" || c.Asset == "" {
		return nil, fmt.Errorf("%w: capability without subject/tenant/asset", ErrAuth)
	}
	return c, nil
}

// MintAdmin returns a policy-API token for the admin service account (role opentdf-admin),
// bound to the admin's DPoP key. It requires the admin client and role in the user token.
func (a *Authority) MintAdmin(u *User) (string, string, error) {
	if u.ClientID != AdminClient || !slices.Contains(u.Roles, AdminRole) {
		return "", "", fmt.Errorf("%w: not the admin service account", ErrAuth)
	}
	return a.mint(u, a.cfg.TTL, map[string]any{
		"preferred_username": "service-account-" + AdminClient,
		"realm_access":       map[string]any{"roles": []string{"opentdf-admin"}},
	})
}

func (a *Authority) mint(u *User, ttl time.Duration, extra map[string]any) (string, string, error) {
	now := a.now()
	jti := newID()
	b := jwt.NewBuilder().Issuer(a.cfg.Issuer).Audience([]string{a.cfg.Audience}).Subject(u.Subject).
		IssuedAt(now).NotBefore(now).Expiration(now.Add(ttl)).JwtID(jti).
		Claim("azp", "bbkasdecide").Claim("cnf", map[string]any{"jkt": u.JKT})
	for k, v := range extra {
		b = b.Claim(k, v)
	}
	tok, err := b.Build()
	if err != nil {
		return "", "", err
	}
	hdr := jws.NewHeaders()
	_ = hdr.Set(jws.TypeKey, "at+jwt")
	out, err := jwt.Sign(tok, jwt.WithKey(jwa.ES256, a.key, jws.WithProtectedHeaders(hdr)))
	return string(out), jti, err
}

// DiscoveryHandler serves the minimal OIDC discovery document KAS needs (issuer, jwks_uri).
func (a *Authority) DiscoveryHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"issuer":                                a.cfg.Issuer,
		"jwks_uri":                              a.cfg.Issuer + JWKSPath,
		"id_token_signing_alg_values_supported": []string{"ES256"},
		"response_types_supported":              []string{},
		"subject_types_supported":               []string{"public"},
	})
}

// JWKSHandler serves the capability verification key.
func (a *Authority) JWKSHandler(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/jwk-set+json")
	_ = json.NewEncoder(w).Encode(a.pub)
}

func ath(accessToken string) string {
	h := sha256.Sum256([]byte(accessToken))
	return base64.RawURLEncoding.EncodeToString(h[:])
}

func newID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return base64.RawURLEncoding.EncodeToString(b[:])
}

// normalizeURL lowercases scheme and host, strips default ports, query and fragment (RFC 9449 §4.3).
func normalizeURL(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return "", errors.New("invalid URL")
	}
	scheme, host, port := strings.ToLower(u.Scheme), strings.ToLower(u.Hostname()), u.Port()
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	return scheme + "://" + host + u.EscapedPath(), nil
}
