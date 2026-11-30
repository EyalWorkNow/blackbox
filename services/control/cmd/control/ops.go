package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"runtime/debug"
	"sort"
	"strings"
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

// Ops serves GET /v1/readyz on the API listener and, on the separate ops
// listener only, GET /metrics (Prometheus text format, no client library).
// /v1/healthz stays a liveness signal that never touches dependencies.
type Ops struct {
	Log     *slog.Logger
	Checks  []Check
	Timeout time.Duration    // per check; 0 means 5 s
	reqs    [6]atomic.Uint64 // responses by status class (index = code/100)
}

func (o *Ops) Register(mux *http.ServeMux) { mux.HandleFunc("GET /v1/readyz", o.readyz) }

// evaluate runs every check (bounded) and reports per-check state. Error
// details go to the log only: the response never carries them.
func (o *Ops) evaluate(ctx context.Context) (map[string]string, bool) {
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
	checks, ready := o.evaluate(r.Context())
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
	checks, ready := o.evaluate(r.Context())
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

// OpsHandler is the ops listener: GET /metrics and nothing else.
func (o *Ops) OpsHandler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /metrics", o.metrics)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if _, p := mux.Handler(r); p == "" || r.URL.Path != "/metrics" {
			http.NotFound(w, r)
			return
		}
		mux.ServeHTTP(w, r)
	})
}
