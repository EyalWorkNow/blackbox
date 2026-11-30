package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"path"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Authorizer is the Security Supervisor's capability check (branch supervisor/core). The
// broker asks it before every outbound request; a nil Authorizer denies everything.
type Authorizer interface {
	Verify(capability, operation, resource string) error
}

// AllowList is a static Authorizer for tests and single-user development. Each entry is
// "capability operation resource". A resource ending in "/*" matches everything below that
// path segment ("api/v1/*" matches "api/v1/x", not "api/v1x"); any other "*" never matches.
type AllowList []string

func (a AllowList) Verify(capability, operation, resource string) error {
	for _, e := range a {
		f := strings.Fields(e)
		if len(f) != 3 || f[0] != capability || f[1] != operation {
			continue
		}
		pat := f[2]
		switch {
		case strings.HasSuffix(pat, "/*") && !strings.Contains(strings.TrimSuffix(pat, "/*"), "*"):
			if strings.HasPrefix(resource, strings.TrimSuffix(pat, "*")) {
				return nil
			}
		case !strings.Contains(pat, "*") && pat == resource:
			return nil
		}
	}
	return fmt.Errorf("capability %q does not grant %s %s", capability, operation, resource)
}

// Secret is held only in broker memory. String() never reveals it.
type Secret struct {
	b       []byte
	once    sync.Once
	needles [][]byte
}

// NewSecret wraps a credential value. The caller should drop its own copy.
func NewSecret(v string) *Secret { return &Secret{b: []byte(v)} }

// NewDummySecret generates a random 32-byte test credential.
func NewDummySecret() (*Secret, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	return &Secret{b: []byte("bbdummy_" + hex.EncodeToString(raw))}, nil
}

func (s *Secret) String() string { return "[REDACTED]" }

// Reveal is used only for header injection and by test fixtures that play the upstream.
func (s *Secret) Reveal() string { return string(s.b) }

// Encodings are the needles the broker searches for (lower-cased) in a response before
// handing it to the agent. They cover the secret and "Bearer <secret>" as raw, hex,
// URL-escaped, and base64 (std/url alphabets, padded or not, at all three byte alignments,
// so the secret is found inside a longer base64 blob). This is best-effort detection, not
// a guarantee: a split, hashed, encrypted or otherwise transformed secret passes.
func (s *Secret) Encodings() [][]byte {
	s.once.Do(func() { s.needles = s.encodings() })
	return s.needles
}

func (s *Secret) encodings() [][]byte {
	var out [][]byte
	add := func(b string) { out = append(out, []byte(strings.ToLower(b))) }
	for _, v := range [][]byte{s.b, append([]byte("Bearer "), s.b...)} {
		add(string(v))
		add(hex.EncodeToString(v))
		add(url.QueryEscape(string(v)))
		add(url.PathEscape(string(v)))
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.URLEncoding} {
			for k := 0; k < 3; k++ {
				e := enc.EncodeToString(append(make([]byte, k), v...))
				skip := 0
				if k > 0 {
					skip = 4 // the first group mixes prefix bytes and secret bytes
				}
				if len(e)-4 > skip+16 {
					// The last group depends on what follows (or on padding); drop it.
					out = append(out, []byte(e[skip:len(e)-4])) // base64 is case-sensitive
				}
			}
		}
	}
	return out
}

var jsonUnicode = regexp.MustCompile(`\\u([0-9a-fA-F]{4})`)

// reflects reports whether body or header contain any encoding of the secret, also after
// undoing JSON \u and \/ escapes, HTML entities and URL escaping.
func (s *Secret) reflects(parts ...[]byte) bool {
	var hay [][]byte
	for _, p := range parts {
		hay = append(hay, p)
		hay = append(hay, bytes.ReplaceAll(jsonUnicode.ReplaceAllFunc(p, func(m []byte) []byte {
			n, _ := strconv.ParseUint(string(m[2:]), 16, 32)
			return []byte(string(rune(n)))
		}), []byte(`\/`), []byte("/")))
		hay = append(hay, []byte(html.UnescapeString(string(p))))
		if u, err := url.QueryUnescape(string(p)); err == nil {
			hay = append(hay, []byte(u))
		}
	}
	for _, h := range hay {
		lower := bytes.ToLower(h)
		for _, n := range s.Encodings() {
			if bytes.Contains(lower, n) || bytes.Contains(h, n) {
				return true
			}
		}
	}
	return false
}

// Route is one allowlisted upstream. The agent addresses it as http://<Name>/<path>.
type Route struct {
	Name       string
	Base       *url.URL // scheme+host(+path prefix) fixed by policy, never by the agent
	Secret     *Secret  // optional: injected as "Authorization: Bearer <secret>"
	Capability string   // passed to Authorizer.Verify for every request on this route
}

const (
	auditMax      = 1024 // ring size: the audit never grows without bound
	auditFieldMax = 200  // agent-controlled fields are truncated to this many bytes
)

// Broker is the Network broker: an HTTP proxy that is the sandbox's only way out.
type Broker struct {
	// Sources, if set before Serve, is the only set of client addresses admitted (e.g. the
	// relay's bridge subnet). Others are closed before any handshake.
	Sources []netip.Prefix

	routes  map[string]Route
	auth    Authorizer
	client  *http.Client
	srv     *http.Server
	mu      sync.Mutex
	audit   []string
	next    int
	maxBody int64
}

func NewBroker(auth Authorizer, routes ...Route) *Broker {
	m := map[string]Route{}
	for _, r := range routes {
		m[strings.ToLower(r.Name)] = r
	}
	return &Broker{
		routes:  m,
		auth:    auth,
		maxBody: 1 << 20,
		client: &http.Client{
			Timeout: 10 * time.Second,
			// Never follow redirects: a redirect must not carry an injected credential elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true, DisableCompression: true},
		},
	}
}

// Serve accepts connections on ln. Every connection must start with the preamble
// "BB-SESSION <token>\n" (written by cmd/bbfwd, never by the agent); others are closed. The
// handshake runs per connection, so a stalled client cannot block other clients.
func (b *Broker) Serve(ln net.Listener, token string) error {
	if token == "" {
		return errors.New("broker: a session token is required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.srv != nil {
		return errors.New("broker: already serving")
	}
	sl := newSessionListener(ln, token, b)
	b.srv = &http.Server{Handler: b, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 30 * time.Second,
		WriteTimeout: 30 * time.Second, IdleTimeout: 60 * time.Second, MaxHeaderBytes: 8 << 10}
	srv := b.srv
	go func() { _ = srv.Serve(sl) }()
	return nil
}

func (b *Broker) Close() error {
	b.mu.Lock()
	srv := b.srv
	b.mu.Unlock()
	if srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return srv.Shutdown(ctx)
}

// Audit returns the retained audit records (at most auditMax, oldest first), one JSON
// object per entry. Agent-controlled fields are escaped and truncated; secrets never appear.
func (b *Broker) Audit() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.audit) < auditMax {
		return append([]string(nil), b.audit...)
	}
	return append(append([]string(nil), b.audit[b.next:]...), b.audit[:b.next]...)
}

type auditRecord struct {
	Event  string `json:"event"`
	Route  string `json:"route,omitempty"`
	Method string `json:"method,omitempty"`
	Target string `json:"target,omitempty"`
	Detail string `json:"detail,omitempty"`
}

func capField(s string) string {
	if len(s) > auditFieldMax {
		return s[:auditFieldMax] + "…(truncated)"
	}
	return s
}

func (b *Broker) record(r auditRecord) {
	r.Route, r.Method, r.Target, r.Detail = capField(r.Route), capField(r.Method), capField(r.Target), capField(r.Detail)
	line, _ := json.Marshal(r) // escapes control characters: no forged lines
	b.mu.Lock()
	defer b.mu.Unlock()
	if len(b.audit) < auditMax {
		b.audit = append(b.audit, string(line))
		return
	}
	b.audit[b.next] = string(line)
	b.next = (b.next + 1) % auditMax
}

// SessionPreamble is what cmd/bbfwd writes before relaying the agent's bytes.
func SessionPreamble(token string) string { return "BB-SESSION " + token + "\n" }

// NewSessionToken returns a random per-sandbox token.
func NewSessionToken() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return hex.EncodeToString(raw), nil
}

type sessionListener struct {
	net.Listener
	token []byte
	b     *Broker
	conns chan net.Conn
	done  chan struct{}
	once  sync.Once
	err   error

	mu      sync.Mutex
	pending []*pendingConn // oldest first
}

type pendingConn struct {
	c   net.Conn
	src netip.Addr
}

// Handshake admission. A silent client cannot lock the relay out: a connection that has not
// sent its preamble is evicted (closed) when its source exceeds maxPendingPerSource or when
// the table is full (the oldest goes first). The relay writes its preamble immediately, so
// an attacker would have to open more than maxPendingHandshakes connections in the
// microseconds between the relay's connect and its first read to evict it, and retries
// then succeed. Broker.Sources, when set, closes connections from other addresses before
// any handshake.
const (
	maxPendingHandshakes = 64
	maxPendingPerSource  = 16
)

func newSessionListener(ln net.Listener, token string, b *Broker) *sessionListener {
	l := &sessionListener{Listener: ln, token: []byte(token), b: b, conns: make(chan net.Conn), done: make(chan struct{})}
	go l.loop()
	return l
}

func sourceOf(c net.Conn) netip.Addr {
	if ap, err := netip.ParseAddrPort(c.RemoteAddr().String()); err == nil {
		return ap.Addr().Unmap()
	}
	return netip.Addr{}
}

func (l *sessionListener) allowedSource(a netip.Addr) bool {
	if len(l.b.Sources) == 0 {
		return true
	}
	for _, p := range l.b.Sources {
		if a.IsValid() && p.Contains(a) {
			return true
		}
	}
	return false
}

// admit registers c as pending, evicting per the rules above. It returns the evicted conns.
func (l *sessionListener) admit(pc *pendingConn) []net.Conn {
	l.mu.Lock()
	defer l.mu.Unlock()
	var evicted []net.Conn
	n := 0
	for _, p := range l.pending {
		if p.src == pc.src {
			n++
		}
	}
	if n >= maxPendingPerSource {
		for i, p := range l.pending {
			if p.src == pc.src {
				evicted = append(evicted, p.c)
				l.pending = append(l.pending[:i], l.pending[i+1:]...)
				break
			}
		}
	}
	if len(l.pending) >= maxPendingHandshakes {
		evicted = append(evicted, l.pending[0].c)
		l.pending = l.pending[1:]
	}
	l.pending = append(l.pending, pc)
	return evicted
}

// release removes pc from the pending table and reports whether it was still there. A
// connection that was evicted (closed) concurrently is never handed to the HTTP server.
func (l *sessionListener) release(pc *pendingConn) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	for i, p := range l.pending {
		if p == pc {
			l.pending = append(l.pending[:i], l.pending[i+1:]...)
			return true
		}
	}
	return false
}

func (l *sessionListener) loop() {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			l.mu.Lock()
			l.err = err
			l.mu.Unlock()
			l.once.Do(func() { close(l.done) })
			return
		}
		src := sourceOf(c)
		if !l.allowedSource(src) {
			l.b.record(auditRecord{Event: "connection_denied", Detail: "source not allowed: " + src.String()})
			c.Close()
			continue
		}
		pc := &pendingConn{c: c, src: src}
		for _, e := range l.admit(pc) {
			l.b.record(auditRecord{Event: "connection_evicted", Detail: "pending handshake evicted"})
			e.Close()
		}
		go func() {
			ok, err := l.check(c)
			// Leave the pending table before anything else: after this point eviction can
			// no longer close the connection under the HTTP server.
			stillPending := l.release(pc)
			if err != nil || !stillPending {
				if err == nil {
					err = errors.New("evicted during handshake")
				}
				l.b.record(auditRecord{Event: "connection_denied", Detail: err.Error()})
				c.Close()
				return
			}
			select {
			case l.conns <- ok:
			case <-l.done:
				ok.Close()
			}
		}()
	}
}

// Accept never returns (nil, nil): net/http would serve a nil connection and crash. When
// the listener is closed before the accept loop has recorded its error, it reports
// net.ErrClosed.
func (l *sessionListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.conns:
		return c, nil
	case <-l.done:
		l.mu.Lock()
		err := l.err
		l.mu.Unlock()
		if err == nil {
			err = net.ErrClosed
		}
		return nil, err
	}
}

func (l *sessionListener) Close() error {
	err := l.Listener.Close()
	l.once.Do(func() { close(l.done) })
	return err
}

// preambleConn replays bytes the bufio.Reader read past the preamble.
type preambleConn struct {
	net.Conn
	r             *bufio.Reader
	local, remote net.Addr // snapshotted at handshake: never nil, even after Close
}

func (c *preambleConn) Read(p []byte) (int, error) { return c.r.Read(p) }
func (c *preambleConn) LocalAddr() net.Addr        { return c.local }
func (c *preambleConn) RemoteAddr() net.Addr       { return c.remote }

// addrOr returns a, or a placeholder if a is nil (some platforms return nil for a closed
// socket's address; net/http dereferences it).
func addrOr(a net.Addr) net.Addr {
	if a == nil || reflectNil(a) {
		return &net.TCPAddr{}
	}
	return a
}

func reflectNil(a net.Addr) bool {
	switch v := a.(type) {
	case *net.TCPAddr:
		return v == nil
	case *net.UnixAddr:
		return v == nil
	}
	return false
}

var errBadSession = errors.New("bad session preamble")

func (l *sessionListener) check(c net.Conn) (net.Conn, error) {
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	r := bufio.NewReaderSize(c, 256)
	line, err := r.ReadSlice('\n')
	_ = c.SetReadDeadline(time.Time{})
	if err != nil {
		return nil, errBadSession
	}
	got, ok := bytes.CutPrefix(bytes.TrimSuffix(line, []byte("\n")), []byte("BB-SESSION "))
	if !ok || subtle.ConstantTimeCompare(got, l.token) != 1 {
		return nil, errBadSession
	}
	return &preambleConn{Conn: c, r: r, local: addrOr(c.LocalAddr()), remote: addrOr(c.RemoteAddr())}, nil
}

func deny(w http.ResponseWriter, code int, reason string) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("X-BB-Broker-Deny", reason)
	w.WriteHeader(code)
	_, _ = io.WriteString(w, "broker denied: "+reason+"\n")
}

func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		b.record(auditRecord{Event: "connect_denied", Target: r.Host})
		deny(w, http.StatusForbidden, "connect_not_allowed")
		return
	}
	// Route selection uses only the host name, never a port or userinfo.
	host := r.Host
	if r.URL.Host != "" {
		host = r.URL.Host
	}
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	route, ok := b.routes[strings.ToLower(host)]
	if !ok {
		b.record(auditRecord{Event: "not_allowlisted", Target: host})
		deny(w, http.StatusForbidden, "destination_not_allowlisted")
		return
	}
	// Backslashes are path separators to some upstreams; refuse rather than normalise.
	// A decoded "?" or "#" (from %3F/%23) would make the authorized path differ from what an
	// upstream parses.
	if strings.ContainsAny(r.URL.Path, "\\?#") || strings.Contains(strings.ToLower(r.RequestURI), "%5c") {
		b.record(auditRecord{Event: "bad_path", Route: route.Name, Target: r.RequestURI})
		deny(w, http.StatusBadRequest, "bad_path")
		return
	}

	// The target comes from the policy base. The agent controls only a cleaned path and the
	// query; "//evil/x" or "../" cannot change scheme, host or escape the prefix.
	target := *route.Base
	clean := path.Clean("/" + r.URL.Path)
	q, err := url.ParseQuery(r.URL.RawQuery)
	if err != nil {
		deny(w, http.StatusBadRequest, "bad_query")
		return
	}
	target.Path = strings.TrimRight(route.Base.Path, "/") + clean
	target.RawPath = ""
	target.RawQuery = q.Encode() // canonical: what is authorized is exactly what is sent
	target.User = nil
	target.Fragment = ""
	resource := route.Name + clean
	if target.RawQuery != "" {
		resource += "?" + target.RawQuery
	}

	if b.auth == nil {
		b.record(auditRecord{Event: "capability_denied", Route: route.Name, Method: r.Method, Target: resource, Detail: "no authorizer configured"})
		deny(w, http.StatusForbidden, "capability_denied")
		return
	}
	if err := b.auth.Verify(route.Capability, r.Method, resource); err != nil {
		b.record(auditRecord{Event: "capability_denied", Route: route.Name, Method: r.Method, Target: resource, Detail: err.Error()})
		deny(w, http.StatusForbidden, "capability_denied")
		return
	}

	reqBody, err := io.ReadAll(io.LimitReader(r.Body, b.maxBody+1))
	if err != nil {
		deny(w, http.StatusBadRequest, "bad_request")
		return
	}
	if int64(len(reqBody)) > b.maxBody {
		b.record(auditRecord{Event: "request_too_large", Route: route.Name, Method: r.Method, Target: resource})
		deny(w, http.StatusRequestEntityTooLarge, "request_body_too_large")
		return
	}
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), bytes.NewReader(reqBody))
	if err != nil {
		deny(w, http.StatusBadRequest, "bad_request")
		return
	}
	// Explicit header allowlist; credentials from the agent are dropped, not forwarded.
	for _, k := range []string{"Content-Type", "Accept", "User-Agent"} {
		if v := r.Header.Get(k); v != "" {
			out.Header.Set(k, v)
		}
	}
	// Compressed responses could hide a reflected credential from the check below.
	out.Header.Set("Accept-Encoding", "identity")
	if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		b.record(auditRecord{Event: "agent_credential_stripped", Route: route.Name})
	}
	if route.Secret != nil {
		out.Header.Set("Authorization", "Bearer "+route.Secret.Reveal())
	}

	resp, err := b.client.Do(out)
	if err != nil {
		b.record(auditRecord{Event: "upstream_error", Route: route.Name, Detail: fmt.Sprintf("%T", err)})
		deny(w, http.StatusBadGateway, "upstream_error")
		return
	}
	defer resp.Body.Close()
	if ce := resp.Header.Get("Content-Encoding"); ce != "" && !strings.EqualFold(ce, "identity") {
		b.record(auditRecord{Event: "encoded_response_refused", Route: route.Name, Detail: ce})
		deny(w, http.StatusBadGateway, "encoded_response_refused")
		return
	}
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, b.maxBody+1))
	if err != nil || int64(len(respBody)) > b.maxBody {
		deny(w, http.StatusBadGateway, "upstream_body_too_large")
		return
	}

	// Refuse to hand the agent anything that reflects the credential (body or headers).
	if route.Secret != nil {
		var hdr bytes.Buffer
		_ = resp.Header.Write(&hdr)
		if route.Secret.reflects(respBody, hdr.Bytes()) {
			b.record(auditRecord{Event: "reflection_blocked", Route: route.Name, Target: resource})
			deny(w, http.StatusBadGateway, "credential_reflection_blocked")
			return
		}
	}
	if v := resp.Header.Get("Content-Type"); v != "" {
		w.Header().Set("Content-Type", v)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
	b.record(auditRecord{Event: "allow", Route: route.Name, Method: r.Method, Target: resource, Detail: fmt.Sprintf("status %d, credential injected: %t", resp.StatusCode, route.Secret != nil)})
}
