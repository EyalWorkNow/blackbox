package sandbox

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"path"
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
// "capability operation resource"; resource may end in "*" for a prefix match.
type AllowList []string

func (a AllowList) Verify(capability, operation, resource string) error {
	for _, e := range a {
		f := strings.Fields(e)
		if len(f) != 3 || f[0] != capability || f[1] != operation {
			continue
		}
		if f[2] == resource || strings.HasSuffix(f[2], "*") && strings.HasPrefix(resource, strings.TrimSuffix(f[2], "*")) {
			return nil
		}
	}
	return fmt.Errorf("capability %q does not grant %s %s", capability, operation, resource)
}

// Secret is held only in broker memory. String() never reveals it.
type Secret struct{ b []byte }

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

// Encodings are the forms of the secret the broker refuses to pass back to the agent.
func (s *Secret) Encodings() [][]byte {
	return [][]byte{
		s.b,
		[]byte(base64.StdEncoding.EncodeToString(s.b)),
		[]byte(base64.RawURLEncoding.EncodeToString(s.b)),
		[]byte(hex.EncodeToString(s.b)),
		[]byte(url.QueryEscape(string(s.b))),
	}
}

// Route is one allowlisted upstream. The agent addresses it as http://<Name>/<path>.
type Route struct {
	Name       string
	Base       *url.URL // scheme+host(+path prefix) fixed by policy, never by the agent
	Secret     *Secret  // optional: injected as "Authorization: Bearer <secret>"
	Capability string   // passed to Authorizer.Verify for every request on this route
}

// Broker is the Network broker: an HTTP proxy that is the sandbox's only way out.
type Broker struct {
	routes  map[string]Route
	auth    Authorizer
	client  *http.Client
	srv     *http.Server
	mu      sync.Mutex
	audit   []string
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
			Transport:     &http.Transport{Proxy: nil, DisableKeepAlives: true},
		},
	}
}

// Serve accepts connections on ln. If token is non-empty every connection must start with
// the preamble "BB-SESSION <token>\n" (written by cmd/bbfwd, never by the agent); others are
// closed. That binds a listener reachable from the VM or bridge network to one session.
func (b *Broker) Serve(ln net.Listener, token string) {
	if token != "" {
		ln = &sessionListener{Listener: ln, token: []byte(token), b: b}
	}
	b.srv = &http.Server{Handler: b, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = b.srv.Serve(ln) }()
}

func (b *Broker) Close() error {
	if b.srv == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	return b.srv.Shutdown(ctx)
}

// Audit returns the audit lines. They never contain secret material.
func (b *Broker) Audit() []string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return append([]string(nil), b.audit...)
}

func (b *Broker) logf(format string, a ...any) {
	b.mu.Lock()
	b.audit = append(b.audit, fmt.Sprintf(format, a...))
	b.mu.Unlock()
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
}

// preambleConn replays bytes the bufio.Reader read past the preamble.
type preambleConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *preambleConn) Read(p []byte) (int, error) { return c.r.Read(p) }

var errBadSession = errors.New("bad session preamble")

// Accept checks the preamble inline. A slow client can delay other accepts by at most the
// 2 s read deadline; acceptable for one sandbox per listener.
func (l *sessionListener) Accept() (net.Conn, error) {
	for {
		c, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		pc, err := l.check(c)
		if err == nil {
			return pc, nil
		}
		l.b.logf("deny connection from %s: %v", c.RemoteAddr(), err)
		c.Close()
	}
}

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
	return &preambleConn{Conn: c, r: r}, nil
}

func deny(w http.ResponseWriter, code int, reason string) {
	w.Header().Set("Content-Type", "text/plain")
	w.Header().Set("X-BB-Broker-Deny", reason)
	w.WriteHeader(code)
	_, _ = io.WriteString(w, "broker denied: "+reason+"\n")
}

func (b *Broker) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		b.logf("deny CONNECT %q (no blind tunnels)", r.Host)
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
		b.logf("deny route %q not in allowlist", host)
		deny(w, http.StatusForbidden, "destination_not_allowlisted")
		return
	}

	// The target comes from the policy base. The agent controls only a cleaned path and the
	// query; "//evil/x" or "../" cannot change scheme, host or escape the prefix.
	target := *route.Base
	clean := path.Clean("/" + r.URL.Path)
	target.Path = strings.TrimRight(route.Base.Path, "/") + clean
	target.RawPath = ""
	target.RawQuery = r.URL.RawQuery
	target.User = nil
	target.Fragment = ""

	if b.auth == nil {
		b.logf("deny %s %s%s: no authorizer configured", r.Method, route.Name, clean)
		deny(w, http.StatusForbidden, "capability_denied")
		return
	}
	if err := b.auth.Verify(route.Capability, r.Method, route.Name+clean); err != nil {
		b.logf("deny %s %s%s: %v", r.Method, route.Name, clean, err)
		deny(w, http.StatusForbidden, "capability_denied")
		return
	}

	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), io.LimitReader(r.Body, b.maxBody))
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
	if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		b.logf("stripped agent-supplied credential header on route %s", route.Name)
	}
	if route.Secret != nil {
		out.Header.Set("Authorization", "Bearer "+route.Secret.Reveal())
	}

	resp, err := b.client.Do(out)
	if err != nil {
		b.logf("upstream error on route %s: %T", route.Name, err)
		deny(w, http.StatusBadGateway, "upstream_error")
		return
	}
	defer resp.Body.Close()
	respBody, err := io.ReadAll(io.LimitReader(resp.Body, b.maxBody+1))
	if err != nil || int64(len(respBody)) > b.maxBody {
		deny(w, http.StatusBadGateway, "upstream_body_too_large")
		return
	}

	// Refuse to hand the agent anything that reflects the credential (body or headers).
	if route.Secret != nil {
		var hdr bytes.Buffer
		_ = resp.Header.Write(&hdr)
		for _, enc := range route.Secret.Encodings() {
			if bytes.Contains(respBody, enc) || bytes.Contains(hdr.Bytes(), enc) {
				b.logf("BLOCKED response on route %s: upstream reflected the credential", route.Name)
				deny(w, http.StatusBadGateway, "credential_reflection_blocked")
				return
			}
		}
	}
	if v := resp.Header.Get("Content-Type"); v != "" {
		w.Header().Set("Content-Type", v)
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
	b.logf("allow %s %s%s -> %d (credential injected: %t)", r.Method, route.Name, clean, resp.StatusCode, route.Secret != nil)
}
