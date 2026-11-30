package main

// Data Pool client for the desktop viewer (DESK protected upload). Every call goes to the
// control API (BB_CONTROL_API, https, trust anchor BB_CA_FILE) with the user's DPoP-bound
// access token ("Authorization: DPoP") and a DPoP proof over the exact method + URL,
// signed by the device key. The server never receives plaintext or key material:
// documents are encrypted here (TDF, same profile and attributes as `protect`) and only
// the ciphertext is uploaded.
//
//	bbhelper catalog [--session-stdin]
//	        tenants where the user is owner/admin and their active assets
//	bbhelper upload --tenant <uuid> --asset <uuid> --file <file.pdf> [--session-stdin]
//	        encrypt in memory and upload as a new version (step-up login when demanded)
//	bbhelper open --tenant <uuid> --asset <uuid> [--session-stdin]
//	        download the latest version into memory and open it (see cmdOpen)

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/opentdf/platform/sdk"
	"golang.org/x/oauth2"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/audit"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/devtls"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/errs"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/idp"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
)

const (
	// maxUploadPlain bounds a document to encrypt (it is streamed from the file; the
	// ciphertext is held in memory).
	maxUploadPlain = 64 << 20
	// maxDownload bounds a downloaded .blackbox container (held in memory).
	maxDownload = 80 << 20
	// TDFContentType is the media type of an uploaded container.
	TDFContentType = "application/vnd.blackbox+tdf"
	// errStepUp marks a 401 that demands a fresher/stronger authentication (RFC 9470).
	codeStepUp = "STEP_UP_REQUIRED"
	// codeConflict: the server refused the PUT as a conflict (409).
	codeConflict = "CONFLICT"
	// codeUnconfirmed: a retried PUT was refused and the version list does not show our
	// upload as available; the user must check before uploading again (never automatic).
	codeUnconfirmed = "UPLOAD_UNCONFIRMED"
	// transferWindow bounds one upload/download overall (the server's transfer window);
	// transferIdle aborts a transfer that makes no progress for this long.
	transferWindow = 15 * time.Minute
	transferIdle   = 60 * time.Second
)

// transferIdleFor is the idle timeout (a variable for tests).
var transferIdleFor = func() time.Duration { return transferIdle }

// apiClient talks to the control API as one user.
type apiClient struct {
	base string // https://host[:port], no trailing slash
	key  jwk.Key
	tok  *oauth2.Token
	hc   *http.Client
}

func controlAPI() (string, error) {
	base := strings.TrimRight(os.Getenv("BB_CONTROL_API"), "/")
	if err := devtls.RequireHTTPS("BB_CONTROL_API", base); err != nil {
		return "", usageError{err.Error()}
	}
	u, err := url.Parse(base)
	if err != nil || u.Path != "" || u.RawQuery != "" || u.User != nil {
		return "", usageError{"BB_CONTROL_API must be an https origin without path"}
	}
	return base, nil
}

// do sends one request with "Authorization: DPoP <token>" and a fresh proof for method +
// target (the URL without query, RFC 9449 §4.2 htu).
func (a *apiClient) do(ctx context.Context, method, target, tenant string, body []byte, ctype string) (*http.Response, error) {
	htu := target
	if i := strings.IndexByte(htu, '?'); i >= 0 {
		htu = htu[:i]
	}
	proof, err := dpop.Proof(a.key, method, htu, a.tok.AccessToken)
	if err != nil {
		return nil, err
	}
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
		if t, ok := ctx.Value(progressKey{}).(func(bool)); ok {
			rd = &progressReader{r: rd, touch: t, left: int64(len(body))}
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "DPoP "+a.tok.AccessToken)
	req.Header.Set("DPoP", proof)
	if tenant != "" {
		req.Header.Set("X-BB-Tenant", tenant)
	}
	if ctype != "" {
		req.Header.Set("Content-Type", ctype)
	}
	if body != nil {
		req.ContentLength = int64(len(body))
	}
	return a.hc.Do(req)
}

// getJSON GETs path and decodes a bounded JSON answer; non-200 → contract code.
func (a *apiClient) getJSON(ctx context.Context, path, tenant string, dst any) string {
	resp, err := a.do(ctx, http.MethodGet, a.base+path, tenant, nil, "")
	if err != nil {
		return transportCode(err)
	}
	defer resp.Body.Close()
	if code := httpCode(resp); code != "" {
		return code
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(dst); err != nil {
		return errs.DependencyUnavailable
	}
	return ""
}

// httpCode maps a control API status to a contract code ("" for 2xx).
func httpCode(resp *http.Response) string {
	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return ""
	case resp.StatusCode == http.StatusUnauthorized && strings.Contains(resp.Header.Get("WWW-Authenticate"), "insufficient_user_authentication"):
		return codeStepUp
	case resp.StatusCode == http.StatusUnauthorized:
		return errs.AuthRequired
	case resp.StatusCode == http.StatusForbidden, resp.StatusCode == http.StatusNotFound:
		return errs.AccessDenied
	case resp.StatusCode == http.StatusConflict:
		return codeConflict
	case resp.StatusCode == http.StatusRequestEntityTooLarge:
		return errs.UnsupportedFormat
	default:
		return errs.DependencyUnavailable
	}
}

var (
	uuidRe  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	acrRe   = regexp.MustCompile(`acr_values="([A-Za-z0-9:._ -]{1,128})"`)
	labelOK = regexp.MustCompile(`^[\pL\pN ._()+,'&-]{1,200}$`)
)

// pkceLogin is idp.PKCELogin (tests substitute it: no browser).
var pkceLogin = idp.PKCELogin

func knownRole(r string) bool {
	switch r {
	case "owner", "admin", "member", "auditor", "guest":
		return true
	}
	return false
}

// session plumbing shared by the Data Pool commands (same contract as open/enroll).
type userSession struct {
	c        cfg
	key      jwk.Key
	tok      *oauth2.Token
	reused   bool
	sessIn   bool
	out      *session
	rejected bool
}

func newUserSession(c cfg, sessIn bool) *userSession {
	u := &userSession{c: c, sessIn: sessIn}
	if sessIn {
		u.key, u.tok, u.reused = readSession(os.Stdin, time.Now())
	}
	return u
}

// login performs a (fresh) PKCE login with the device key; opts add authorization
// parameters (step-up: prompt=login, max_age=0, acr_values).
func (u *userSession) login(ctx context.Context, opts ...oauth2.AuthCodeOption) string {
	if u.key == nil {
		k, err := idp.NewDPoPKey()
		if err != nil {
			return errs.Internal
		}
		u.key = k
	}
	tok, err := pkceLogin(ctx, u.c.authEndpoint, u.c.tokenEndpoint, u.c.clientID, u.key, func(_ context.Context, au string) error {
		_, err := fmt.Fprintln(os.Stderr, loginLine(os.Getenv("BB_LOGIN_NONCE"), au))
		return err
	}, opts...)
	if errors.Is(err, idp.ErrRejected) {
		return errs.AuthRequired
	} else if err != nil {
		return errs.DependencyUnavailable
	}
	u.tok = tok
	if u.sessIn {
		u.out = encodeSession(u.key, tok)
	}
	return ""
}

// ensure logs in unless a reusable session was given.
func (u *userSession) ensure(ctx context.Context) string {
	if u.reused {
		return ""
	}
	return u.login(ctx)
}

// retry runs call; if the reused session was rejected (AUTH_REQUIRED) it logs in once and
// retries.
func (u *userSession) retry(ctx context.Context, call func() string) string {
	code := call()
	if code == errs.AuthRequired && u.reused {
		u.rejected, u.reused = true, false
		if code = u.login(ctx); code == "" {
			code = call()
		}
	}
	return code
}

func (u *userSession) client(base string) *apiClient {
	return &apiClient{base: base, key: u.key, tok: u.tok, hc: noRedirectClient(60 * time.Second)}
}

// noRedirectClient never follows redirects: a 3xx is answered as is (and refused by the
// caller), so a DPoP-bound token or a ciphertext is never re-sent to another URL.
func noRedirectClient(timeout time.Duration) *http.Client {
	return &http.Client{Timeout: timeout, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
}

type catalogTenant struct {
	TenantID   string         `json:"tenant_id"`
	TenantSlug string         `json:"tenant_slug"`
	Role       string         `json:"role"`
	Assets     []catalogAsset `json:"assets"`
	// Notice: the documents of this company could not be listed (a contract code); the
	// other companies are listed regardless.
	Notice string `json:"notice,omitempty"`
}

type catalogAsset struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Classification string `json:"classification"`
	CanOpen        *bool  `json:"can_open,omitempty"` // passed through when the server sends it
}

type dpResult struct {
	Result          string          `json:"result"` // ok | uploaded | deny
	ReasonCode      string          `json:"reason_code,omitempty"`
	Tenants         []catalogTenant `json:"tenants,omitempty"`
	AssetID         string          `json:"asset_id,omitempty"`
	VersionSeq      int64           `json:"version_seq,omitempty"`
	Session         *session        `json:"session,omitempty"`
	SessionRejected bool            `json:"session_rejected,omitempty"`
}

func (u *userSession) finish(stdout io.Writer, r dpResult, code string) error {
	if code != "" {
		r = dpResult{Result: "deny", ReasonCode: code}
	}
	r.Session, r.SessionRejected = u.out, u.rejected
	return json.NewEncoder(stdout).Encode(r)
}

type apiAsset struct {
	ID             string `json:"id"`
	Name           string `json:"name"`
	Classification string `json:"classification"`
	Lifecycle      string `json:"lifecycle"`
	CanOpen        *bool  `json:"can_open"`
}

// catalog lists every tenant of the user with the active assets it may see (GET /v1/assets
// is the server's view predicate: grants for members, shared documents for guests). Upload
// is offered only where the role is owner or admin; the server decides either way.
func catalog(ctx context.Context, a *apiClient) ([]catalogTenant, string) {
	var me struct {
		Memberships []struct {
			TenantID   string `json:"tenant_id"`
			TenantSlug string `json:"tenant_slug"`
			Role       string `json:"role"`
		} `json:"memberships"`
	}
	if code := a.getJSON(ctx, "/v1/me", "", &me); code != "" {
		return nil, code
	}
	var out []catalogTenant
	for _, m := range me.Memberships {
		if !uuidRe.MatchString(m.TenantID) || !knownRole(m.Role) || len(out) >= 50 {
			continue
		}
		t := catalogTenant{TenantID: m.TenantID, TenantSlug: m.TenantSlug, Role: m.Role, Assets: []catalogAsset{}}
		if !labelOK.MatchString(t.TenantSlug) {
			t.TenantSlug = ""
		}
		// One company's failure is isolated: it is listed with a notice and the others are
		// still shown. An expired session is global (the caller signs in again).
		if code := listTenantAssets(ctx, a, &t); code != "" {
			if code == errs.AuthRequired || code == codeStepUp {
				return nil, errs.AuthRequired
			}
			t.Notice = code
		}
		out = append(out, t)
	}
	return out, ""
}

const (
	catalogPageSize = 100
	catalogMaxPages = 50 // at most 5000 documents per company, then a notice
	// codeTruncated: the company has more documents than the catalog lists.
	codeTruncated = "CATALOG_TRUNCATED"
)

// listTenantAssets pages through GET /v1/assets for one company. Owners, admins and members
// follow next_cursor (bounded); guests and auditors get one server-capped list without
// cursors (the server refuses them), so a next_cursor there only marks truncation.
func listTenantAssets(ctx context.Context, a *apiClient, t *catalogTenant) string {
	pageable := t.Role == "owner" || t.Role == "admin" || t.Role == "member"
	cursor := ""
	for page := 0; ; page++ {
		path := fmt.Sprintf("/v1/assets?limit=%d", catalogPageSize)
		if cursor != "" {
			path += "&cursor=" + url.QueryEscape(cursor)
		}
		var list struct {
			Items      []apiAsset `json:"items"`
			Total      int        `json:"total"`
			NextCursor string     `json:"next_cursor"`
		}
		if code := a.getJSON(ctx, path, t.TenantID, &list); code != "" {
			return code
		}
		for _, as := range list.Items {
			if !uuidRe.MatchString(as.ID) || as.Lifecycle != "active" || !profile.ValidClassification(as.Classification) {
				continue
			}
			name := as.Name
			if !labelOK.MatchString(name) {
				name = "(unnamed)"
			}
			t.Assets = append(t.Assets, catalogAsset{ID: as.ID, Name: name, Classification: as.Classification, CanOpen: as.CanOpen})
		}
		if list.NextCursor == "" {
			return ""
		}
		if !pageable || page+1 >= catalogMaxPages || len(list.NextCursor) > 1024 || list.NextCursor == cursor {
			return codeTruncated
		}
		cursor = list.NextCursor
	}
}

func cmdCatalog(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("catalog", flag.ContinueOnError)
	sessIn := fs.Bool("session-stdin", false, "exchange the login session with the caller")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	c, err := config()
	if err != nil {
		return err
	}
	base, err := controlAPI()
	if err != nil {
		return err
	}
	u := newUserSession(c, *sessIn)
	var tenants []catalogTenant
	code := u.ensure(ctx)
	if code == "" {
		code = u.retry(ctx, func() string {
			var c string
			tenants, c = catalog(ctx, u.client(base))
			return c
		})
	}
	return u.finish(stdout, dpResult{Result: "ok", Tenants: tenants}, code)
}

// tdfWriter encrypts r (size bytes) into w as a TDF with the profile's attributes. The real
// one is the OpenTDF SDK (sdkTDFWriter); tests substitute it.
type tdfWriter func(ctx context.Context, w io.Writer, r io.Reader, size int64, tenant, asset, class, versionID string) error

// newTDFWriter builds the encrypter for one user (overridden in tests only).
var newTDFWriter = func(c cfg, key jwk.Key, tok *oauth2.Token) (tdfWriter, func(), error) {
	s, err := newSDK(c, key, tok)
	if err != nil {
		return nil, nil, err
	}
	return func(ctx context.Context, w io.Writer, r io.Reader, size int64, tenant, asset, class, versionID string) error {
		meta, _ := json.Marshal(profile.Meta{Profile: profile.ProfileName, AssetID: asset, VersionID: versionID})
		_, err := s.CreateTDFContext(ctx, w, r,
			sdk.WithAutoconfigure(false),
			sdk.WithKasInformation(sdk.KASInfo{URL: c.kasURL, Algorithm: "rsa:2048", Default: true}),
			sdk.WithDataAttributes(profile.TenantFQN(tenant), profile.AssetFQN(asset), profile.ClassificationFQN(class)),
			sdk.WithMimeType("application/pdf"),
			sdk.WithInputSize(size),
			sdk.WithAssertions(sdk.AssertionConfig{
				ID: profile.MetaAssertionID, Type: sdk.BaseAssertion, Scope: sdk.PayloadScope, AppliesToState: sdk.Unencrypted,
				Statement: sdk.Statement{Format: "json", Schema: profile.ProfileName, Value: string(meta)},
			}),
		)
		return err
	}, func() { _ = s.Close() }, nil
}

// encryptPDF streams the PDF at path through TDF encryption into memory. The plaintext is
// never written anywhere: the encrypter reads the open file and writes only ciphertext
// into an in-memory buffer (no temp file, no second copy of the plaintext).
func encryptPDF(ctx context.Context, c cfg, key jwk.Key, tok *oauth2.Token, path, tenant, asset, class, versionID string) ([]byte, string) {
	f, err := os.Open(path)
	if err != nil {
		return nil, errs.InvalidRequest
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Size() < 5 || st.Size() > maxUploadPlain {
		return nil, errs.UnsupportedFormat
	}
	head := make([]byte, 5)
	if _, err := io.ReadFull(f, head); err != nil || string(head) != "%PDF-" {
		return nil, errs.UnsupportedFormat
	}
	if _, err := f.Seek(0, io.SeekStart); err != nil {
		return nil, errs.Internal
	}
	enc, closeFn, err := newTDFWriter(c, key, tok)
	if err != nil {
		return nil, classify(err)
	}
	defer closeFn()
	var buf bytes.Buffer
	if err := enc(ctx, &buf, f, st.Size(), tenant, asset, class, versionID); err != nil {
		return nil, classify(err)
	}
	return buf.Bytes(), ""
}

type uploadSlot struct {
	UploadID   string `json:"upload_id"`
	VersionSeq int64  `json:"version_seq"`
	MaxBytes   int64  `json:"max_bytes"`
	ExpiresAt  string `json:"expires_at"`
	UploadURL  string `json:"upload_url"`
}

// checkUploadURL accepts only {base}/v1/uploads/{upload_id} (same origin as the control
// API): the DPoP-bound token is never sent anywhere else.
func checkUploadURL(base string, s uploadSlot) (string, bool) {
	if !uuidRe.MatchString(s.UploadID) {
		return "", false
	}
	want := base + "/v1/uploads/" + s.UploadID
	if s.UploadURL == "" || s.UploadURL == "/v1/uploads/"+s.UploadID {
		return want, true
	}
	return want, s.UploadURL == want
}

func cmdUpload(ctx context.Context, args []string, stdout io.Writer) error {
	fs := flag.NewFlagSet("upload", flag.ContinueOnError)
	tenant := fs.String("tenant", "", "tenant UUID")
	asset := fs.String("asset", "", "asset UUID (the document entry)")
	file := fs.String("file", "", "PDF to protect and upload")
	sessIn := fs.Bool("session-stdin", false, "exchange the login session with the caller")
	fs.SetOutput(io.Discard)
	if err := fs.Parse(args); err != nil {
		return usageError{err.Error()}
	}
	if !uuidRe.MatchString(*tenant) || !uuidRe.MatchString(*asset) || *file == "" {
		return usageError{"--tenant, --asset (lowercase UUIDs) and --file are required"}
	}
	c, err := config()
	if err != nil {
		return err
	}
	base, err := controlAPI()
	if err != nil {
		return err
	}
	sink, err := audit.NewJSONL(c.auditPath)
	if err != nil {
		return usageError{err.Error()}
	}
	u := newUserSession(c, *sessIn)
	var res dpResult
	code := u.ensure(ctx)
	if code == "" {
		code = u.retry(ctx, func() string {
			var cd string
			res, cd = upload(ctx, u, base, *tenant, *asset, *file)
			return cd
		})
	}
	decision := "allow"
	if code != "" {
		decision = "deny"
	}
	if err := sink.Emit(audit.New(*tenant, audit.Actor{Type: "user", ID: subject(u.tok)}, "asset.upload",
		audit.Target{Type: "asset", ID: *asset}, decision, code, audit.NewCorrelationID())); err != nil {
		return fmt.Errorf("audit unavailable: %w", err)
	}
	return u.finish(stdout, res, code)
}

// upload: classification from the server's asset record, encrypt, reserve, PUT.
func upload(ctx context.Context, u *userSession, base, tenant, asset, file string) (dpResult, string) {
	a := u.client(base)
	var as apiAsset
	if code := a.getJSON(ctx, "/v1/assets/"+asset, tenant, &as); code != "" {
		return dpResult{}, code
	}
	if as.ID != asset || as.Lifecycle != "active" || !profile.ValidClassification(as.Classification) {
		return dpResult{}, errs.AccessDenied
	}
	ct, code := encryptPDF(ctx, u.c, u.key, u.tok, file, tenant, asset, as.Classification, audit.NewUUID())
	if code != "" {
		return dpResult{}, code
	}
	sum := sha256.Sum256(ct)
	body, _ := json.Marshal(map[string]any{"size_bytes": len(ct), "sha256": hex.EncodeToString(sum[:]), "format": "tdf3-zip"})
	reserve := func(a *apiClient) (uploadSlot, string) {
		var slot uploadSlot
		resp, err := a.do(ctx, http.MethodPost, base+"/v1/assets/"+asset+"/uploads", tenant, body, "application/json")
		if err != nil {
			return slot, transportCode(err)
		}
		defer resp.Body.Close()
		code := httpCode(resp)
		if code == codeStepUp {
			lastChallenge = resp.Header.Get("WWW-Authenticate")
		}
		if code == "" && json.NewDecoder(io.LimitReader(resp.Body, 64<<10)).Decode(&slot) != nil {
			code = errs.DependencyUnavailable
		}
		return slot, code
	}
	slot, code := reserve(a)
	stepped := false
	if code == codeStepUp {
		// The server demands a recent strong sign-in before it reserves (small request, so
		// the challenge always arrives as an answer, never as a broken upload).
		if code = u.stepUp(ctx); code == "" {
			stepped = true
			a = u.client(base)
			slot, code = reserve(a)
		}
		if code == codeStepUp {
			code = errs.AuthRequired
		}
	}
	if code != "" {
		return dpResult{}, code
	}
	put, ok := checkUploadURL(base, slot)
	if !ok {
		return dpResult{}, errs.DependencyUnavailable
	}
	if slot.MaxBytes > 0 && int64(len(ct)) > slot.MaxBytes {
		return dpResult{}, errs.UnsupportedFormat
	}
	code = putCiphertext(ctx, a, put, tenant, ct)
	if code == errs.Offline {
		// A server that answers 401 (e.g. step-up) while the body is still streaming closes
		// the connection: the client sees a transport error, not the answer. Retry the PUT
		// once with a fresh proof; a step-up answer then arrives as a response.
		code = putCiphertext(ctx, a, put, tenant, ct)
		if code == codeConflict {
			// The first PUT may have completed although its answer was lost: look for our
			// version (same SHA-256, available). Never upload again automatically.
			if confirmUploaded(ctx, a, tenant, asset, slot.VersionSeq, hex.EncodeToString(sum[:])) {
				code = ""
			} else {
				code = codeUnconfirmed
			}
		}
	}
	if code == codeStepUp && !stepped {
		// RFC 9470: the server wants a recent strong authentication; sign in again (same
		// device key) and retry once.
		if code = u.stepUp(ctx); code == "" {
			code = putCiphertext(ctx, u.client(base), put, tenant, ct)
		}
	}
	if code == codeStepUp {
		code = errs.AuthRequired
	}
	if code != "" {
		return dpResult{}, code
	}
	return dpResult{Result: "uploaded", AssetID: asset, VersionSeq: slot.VersionSeq}, ""
}

// stepUp signs in again with the device key, forcing a fresh (strong) authentication with
// the parameters of the last challenge.
func (u *userSession) stepUp(ctx context.Context) string {
	opts := []oauth2.AuthCodeOption{oauth2.SetAuthURLParam("prompt", "login"), oauth2.SetAuthURLParam("max_age", "0")}
	if m := acrRe.FindStringSubmatch(lastChallenge); m != nil {
		opts = append(opts, oauth2.SetAuthURLParam("acr_values", m[1]))
	}
	return u.login(ctx, opts...)
}

// lastChallenge keeps the WWW-Authenticate of the last step-up answer (one upload per process).
var lastChallenge string

type progressKey struct{}

// progressReader reports bytes moving to touch(true). A request body (left > 0) reports
// touch(false) once its last byte is read: the client then waits for the server's answer,
// which is not an idle stall.
type progressReader struct {
	r     io.Reader
	touch func(flowing bool)
	left  int64 // request body bytes still to send; -1 for a response body
}

func (p *progressReader) Read(b []byte) (int, error) {
	n, err := p.r.Read(b)
	if n > 0 {
		if p.left > 0 {
			p.left -= int64(n)
		}
		p.touch(p.left != 0)
	}
	return n, err
}

// transferCtx bounds a transfer by the server's window overall and aborts it when bytes
// were flowing and then none moved for idle. While the server works (before the first
// request byte, after the last one, and before the response headers) only the window
// applies: the idle timer runs only between touch(true) and touch(false).
func transferCtx(parent context.Context, window, idle time.Duration) (context.Context, func()) {
	ctx, cancel := context.WithTimeout(parent, window)
	var mu sync.Mutex
	last, flowing := time.Now(), false
	touch := func(f bool) { mu.Lock(); last, flowing = time.Now(), f; mu.Unlock() }
	stop := make(chan struct{})
	go func() {
		t := time.NewTicker(idle / 4)
		defer t.Stop()
		for {
			select {
			case <-stop:
				return
			case <-ctx.Done():
				return
			case <-t.C:
				mu.Lock()
				stalled := flowing && time.Since(last) > idle
				mu.Unlock()
				if stalled {
					cancel()
					return
				}
			}
		}
	}()
	return context.WithValue(ctx, progressKey{}, touch), func() { close(stop); cancel() }
}

// transferClient is a copy without the client-wide timeout (the transfer context bounds it).
func (a *apiClient) transferClient() *apiClient {
	hc := *a.hc
	hc.Timeout = 0
	c := *a
	c.hc = &hc
	return &c
}

func putCiphertext(ctx context.Context, a *apiClient, target, tenant string, ct []byte) string {
	ctx, done := transferCtx(ctx, transferWindow, transferIdleFor())
	defer done()
	resp, err := a.transferClient().do(ctx, http.MethodPut, target, tenant, ct, TDFContentType)
	if err != nil {
		return transportCode(err)
	}
	defer resp.Body.Close()
	code := httpCode(resp)
	if code == codeStepUp {
		lastChallenge = resp.Header.Get("WWW-Authenticate")
	}
	return code
}

// confirmUploaded reports whether the asset's version seq is available with exactly our
// ciphertext digest.
func confirmUploaded(ctx context.Context, a *apiClient, tenant, asset string, seq int64, sha string) bool {
	var vs struct {
		Items []struct {
			Seq    int64  `json:"seq"`
			SHA256 string `json:"sha256"`
			State  string `json:"state"`
		} `json:"items"`
	}
	if a.getJSON(ctx, "/v1/assets/"+asset+"/versions", tenant, &vs) != "" {
		return false
	}
	for _, v := range vs.Items {
		if v.Seq == seq && strings.EqualFold(v.SHA256, sha) && v.State == "available" {
			return true
		}
	}
	return false
}

// download fetches the latest version's .blackbox container into memory.
func download(ctx context.Context, a *apiClient, tenant, asset string) ([]byte, string) {
	ctx, done := transferCtx(ctx, transferWindow, transferIdleFor())
	defer done()
	resp, err := a.transferClient().do(ctx, http.MethodGet, a.base+"/v1/assets/"+asset+"/versions/latest/content", tenant, nil, "")
	if err != nil {
		return nil, transportCode(err)
	}
	defer resp.Body.Close()
	if code := httpCode(resp); code != "" {
		return nil, code
	}
	want := strings.ToLower(strings.TrimSpace(resp.Header.Get("X-BB-SHA256")))
	if len(want) != 64 {
		return nil, errs.DependencyUnavailable // the server states the container's digest; no digest, no open
	}
	var body io.Reader = resp.Body
	if t, ok := ctx.Value(progressKey{}).(func(bool)); ok {
		t(true) // headers arrived: the body is flowing now
		body = &progressReader{r: body, touch: t, left: -1}
	}
	b, err := io.ReadAll(io.LimitReader(body, maxDownload+1))
	if err != nil {
		return nil, errs.DependencyUnavailable
	}
	if len(b) > maxDownload {
		return nil, errs.UnsupportedFormat
	}
	got := sha256.Sum256(b)
	if hex.EncodeToString(got[:]) != want {
		return nil, errs.InvalidRequest // truncated or altered in transit/storage
	}
	return b, ""
}
