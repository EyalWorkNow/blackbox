package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"runtime/debug"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Check is one readiness dependency. Run returns nil when the dependency is
// usable. A Check with a nil Run is informational: it reports Info and never
// changes readiness (e.g. "rollback_anchor": "disabled-dev-only" in dev).
type Check struct {
	Name string
	Run  func(context.Context) error
	Info string
}

// Ops serves GET /readyz and GET /metrics on the separate ops listener ONLY
// (BLACKBOX_OPS_LISTEN_ADDR): readiness touches the database, the ledger and
// the authorization state, so it must not be reachable, unthrottled, from the
// public API listener. The public /v1/healthz stays a liveness signal that
// never touches a dependency. Evaluations are cached for CacheTTL and computed
// by one caller at a time, so a probe flood costs at most one evaluation per TTL.
type Ops struct {
	Log      *slog.Logger
	Checks   []Check
	Timeout  time.Duration    // per check; 0 means 5 s
	CacheTTL time.Duration    // 0 means 2 s
	reqs     [6]atomic.Uint64 // responses by status class (index = code/100)

	mu        sync.Mutex // held while evaluating: concurrent callers wait and share the result
	at        time.Time
	last      map[string]string
	lastReady bool
}

// evaluate returns the cached readiness, re-running the checks at most once
// per CacheTTL. Error details go to the log only: responses never carry them.
// The checks run under context.Background() with per-check timeouts, never
// under a caller's request context: a probe that disconnects early must not
// poison the shared cached result for everyone else.
func (o *Ops) evaluate() (map[string]string, bool) {
	ttl := o.CacheTTL
	if ttl <= 0 {
		ttl = 2 * time.Second
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.last != nil && time.Since(o.at) < ttl {
		return maps.Clone(o.last), o.lastReady
	}
	out, ready := o.run(context.Background())
	o.at, o.last, o.lastReady = time.Now(), out, ready
	return maps.Clone(out), ready
}

func (o *Ops) run(ctx context.Context) (map[string]string, bool) {
	out, ready := map[string]string{}, true
	for _, c := range o.Checks {
		if c.Run == nil {
			out[c.Name] = c.Info
			continue
		}
		d := o.Timeout
		if d <= 0 {
			d = 5 * time.Second
		}
		cctx, cancel := context.WithTimeout(ctx, d)
		err := c.Run(cctx)
		cancel()
		if err != nil {
			out[c.Name], ready = "fail", false
			o.Log.Warn("readiness check failed", "check", c.Name, "err", err)
			continue
		}
		out[c.Name] = "ok"
	}
	return out, ready
}

func (o *Ops) readyz(w http.ResponseWriter, r *http.Request) {
	checks, ready := o.evaluate()
	body := struct {
		Status string            `json:"status"`
		Checks map[string]string `json:"checks"`
	}{"ready", checks}
	w.Header().Set("Content-Type", "application/json")
	if !ready {
		body.Status = "not_ready"
		w.WriteHeader(http.StatusServiceUnavailable)
	}
	_ = json.NewEncoder(w).Encode(body)
}

func (o *Ops) metrics(w http.ResponseWriter, r *http.Request) {
	checks, ready := o.evaluate()
	var b strings.Builder
	b.WriteString("# HELP bb_http_responses_total API responses by status class.\n# TYPE bb_http_responses_total counter\n")
	for i := 1; i <= 5; i++ {
		fmt.Fprintf(&b, "bb_http_responses_total{class=\"%dxx\"} %d\n", i, o.reqs[i].Load())
	}
	b.WriteString("# HELP bb_ready 1 when every readiness check passes.\n# TYPE bb_ready gauge\n")
	fmt.Fprintf(&b, "bb_ready %d\n", b2i(ready))
	b.WriteString("# HELP bb_check_ok Per readiness check: 1 ok, 0 failed or informational.\n# TYPE bb_check_ok gauge\n")
	names := make([]string, 0, len(checks))
	for n := range checks {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		fmt.Fprintf(&b, "bb_check_ok{check=%q} %d\n", n, b2i(checks[n] == "ok"))
	}
	rev, gover := "unknown", "unknown"
	if bi, ok := debug.ReadBuildInfo(); ok {
		gover = bi.GoVersion
		for _, s := range bi.Settings {
			if s.Key == "vcs.revision" {
				rev = s.Value
			}
		}
	}
	b.WriteString("# HELP bb_build_info Build of the running binary.\n# TYPE bb_build_info gauge\n")
	fmt.Fprintf(&b, "bb_build_info{go_version=%q,vcs_revision=%q} 1\n", gover, rev)
	w.Header().Set("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
	_, _ = w.Write([]byte(b.String()))
}

func b2i(v bool) int {
	if v {
		return 1
	}
	return 0
}

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(c int) {
	if s.code == 0 {
		s.code = c
	}
	s.ResponseWriter.WriteHeader(c)
}

// Unwrap lets http.ResponseController reach the connection (per-request
// read/write deadlines of the protected upload/download, Flush).
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// Count wraps the API handler and counts responses by status class.
func (o *Ops) Count(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w}
		defer func() {
			if c := sw.code / 100; c >= 1 && c <= 5 {
				o.reqs[c].Add(1)
			} else if sw.code == 0 {
				o.reqs[2].Add(1) // handler wrote nothing: net/http sends 200
			}
		}()
		h.ServeHTTP(sw, r)
	})
}

// OpsHandler is the ops listener: GET /readyz, GET /metrics and nothing else.
func (o *Ops) OpsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", o.metrics)
	mux.HandleFunc("GET /readyz", o.readyz)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, p := mux.Handler(r); p == "" || (r.URL.Path != "/metrics" && r.URL.Path != "/readyz") {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
