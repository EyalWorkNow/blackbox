// Package sbx is a research prototype of the BLACKBOX "Protected Workspace" launcher.
//
// It is NOT production code. It demonstrates three invariants on a real OS:
//   - the child can only touch its workspace directory (plus read-only runtime files);
//   - the child has no network except one Unix socket served by the Network broker;
//   - the broker injects a credential into allowlisted outbound requests and the child
//     never receives the credential (not in env, argv, files or responses).
//
// See docs/security/agent-isolation.md §9 for what this does and does not prove.
package sbx

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"path"
	"strings"
	"sync"
	"time"
)

// Secret is held only in broker memory. String() never reveals it.
type Secret struct{ b []byte }

// NewDummySecret generates a random 32-byte secret at runtime (hex encoded when used).
func NewDummySecret() (*Secret, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return nil, err
	}
	return &Secret{b: []byte("bbdummy_" + hex.EncodeToString(raw))}, nil
}

func (s *Secret) String() string { return "[REDACTED]" }

// Reveal is for the broker's header injection and for test fixtures that play the
// remote service. It is never called on any path that writes to the child.
func (s *Secret) Reveal() string { return string(s.b) }

// encodings returns forms of the secret the broker refuses to pass back to the child.
func (s *Secret) encodings() [][]byte {
	return [][]byte{
		s.b,
		[]byte(base64.StdEncoding.EncodeToString(s.b)),
		[]byte(base64.RawURLEncoding.EncodeToString(s.b)),
		[]byte(hex.EncodeToString(s.b)),
		[]byte(url.QueryEscape(string(s.b))),
	}
}

// Route is one allowlisted upstream. The child addresses it as http://<Name>/<path>.
type Route struct {
	Name   string
	Base   *url.URL // scheme+host(+path prefix) fixed by policy, never by the child
	Secret *Secret  // optional: injected as "Authorization: Bearer <secret>"
}

// Broker is the Network broker: an HTTP proxy on a Unix socket.
type Broker struct {
	routes  map[string]Route
	client  *http.Client
	ln      net.Listener
	srv     *http.Server
	mu      sync.Mutex
	audit   []string
	maxBody int64
}

func NewBroker(routes ...Route) *Broker {
	m := map[string]Route{}
	for _, r := range routes {
		m[strings.ToLower(r.Name)] = r
	}
	return &Broker{
		routes:  m,
		maxBody: 1 << 20,
		client: &http.Client{
			Timeout: 10 * time.Second,
			// Never follow redirects: a redirect must not carry an injected credential elsewhere.
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
			Transport: &http.Transport{
				Proxy:             nil, // ignore ambient HTTP(S)_PROXY
				DisableKeepAlives: true,
			},
		},
	}
}

// Serve listens on a Unix socket at sockPath (mode 0600).
func (b *Broker) Serve(sockPath string) error {
	_ = os.Remove(sockPath)
	ln, err := net.Listen("unix", sockPath)
	if err != nil {
		return err
	}
	if err := os.Chmod(sockPath, 0o600); err != nil {
		ln.Close()
		return err
	}
	b.ln = ln
	b.srv = &http.Server{Handler: b, ReadHeaderTimeout: 5 * time.Second}
	go func() { _ = b.srv.Serve(ln) }()
	return nil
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
	line := fmt.Sprintf(format, a...)
	b.mu.Lock()
	b.audit = append(b.audit, line)
	b.mu.Unlock()
	if os.Getenv("BBSBX_VERBOSE") != "" {
		log.Print("broker: " + line)
	}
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

	// Build the target from the policy base. The child controls only a cleaned path and the
	// query; "//evil/x" or "../" cannot change scheme, host or escape the prefix.
	target := *route.Base
	clean := path.Clean("/" + r.URL.Path)
	target.Path = strings.TrimRight(route.Base.Path, "/") + clean
	target.RawPath = ""
	target.RawQuery = r.URL.RawQuery
	target.User = nil
	target.Fragment = ""

	body := io.LimitReader(r.Body, b.maxBody)
	out, err := http.NewRequestWithContext(r.Context(), r.Method, target.String(), body)
	if err != nil {
		deny(w, http.StatusBadRequest, "bad_request")
		return
	}
	// Explicit header allowlist; credentials from the child are dropped, not forwarded.
	for _, k := range []string{"Content-Type", "Accept", "User-Agent"} {
		if v := r.Header.Get(k); v != "" {
			out.Header.Set(k, v)
		}
	}
	if r.Header.Get("Authorization") != "" || r.Header.Get("Cookie") != "" {
		b.logf("stripped child-supplied credential header on route %s", route.Name)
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

	// Refuse to hand the child anything that reflects the credential (body or headers).
	if route.Secret != nil {
		var hdr bytes.Buffer
		_ = resp.Header.Write(&hdr)
		for _, enc := range route.Secret.encodings() {
			if bytes.Contains(respBody, enc) || bytes.Contains(hdr.Bytes(), enc) {
				b.logf("BLOCKED response on route %s: upstream reflected the credential", route.Name)
				deny(w, http.StatusBadGateway, "credential_reflection_blocked")
				return
			}
		}
	}

	for _, k := range []string{"Content-Type"} {
		if v := resp.Header.Get(k); v != "" {
			w.Header().Set(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = w.Write(respBody)
	b.logf("allow %s %s%s -> %d (credential injected: %t)", r.Method, route.Name, clean, resp.StatusCode, route.Secret != nil)
}
