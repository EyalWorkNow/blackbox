package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers/gorillamux"
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

func loadSpec(t *testing.T) *openapi3.T {
	doc, err := openapi3.NewLoader().LoadFromFile("../../../../packages/contracts/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatalf("contract invalid: %v", err)
	}
	return doc
}

// Every response the server produces must validate against the published contract,
// including error responses (validated against the Error schema directly).
func TestResponsesMatchContract(t *testing.T) {
	doc := loadSpec(t)
	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		t.Fatal(err)
	}
	errSchema := doc.Components.Schemas["Error"].Value
	h := Routes(quiet)
	idRe := regexp.MustCompile(`^[0-9a-f]{32}$`)

	cases := []struct {
		method, path string
		status       int
	}{
		{"GET", "/v1/healthz", 200},
		{"GET", "/v1/readyz", 404}, // readiness is served on the ops listener only
		{"GET", "/metrics", 404},
		{"GET", "/v1/nope", 404},
		{"GET", "/healthz", 404},
		{"POST", "/v1/healthz", 404}, // wrong method reveals nothing
		{"OPTIONS", "/v1/healthz", 404},
		{"GET", "/v1/../etc/passwd", 404},
		{"GET", "/v1//healthz", 404},      // would be ServeMux 301
		{"GET", "/v1/./healthz", 404},     // would be ServeMux 301
		{"GET", "/v1/../v1/healthz", 404}, // would be ServeMux 301
		{"GET", "/v1/healthz/", 404},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			req := httptest.NewRequest(c.method, "http://x"+c.path, nil)
			req.URL.Path = c.path // keep the raw, uncleaned path
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.status {
				t.Fatalf("status %d want %d (Location=%q) body %s", rec.Code, c.status, rec.Header().Get("Location"), rec.Body)
			}
			hdrID := rec.Header().Get("X-Correlation-ID")
			if !idRe.MatchString(hdrID) {
				t.Fatal("missing server-generated correlation id")
			}
			if rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Cache-Control") != "no-store" {
				t.Fatal("missing security headers")
			}
			if c.status != 200 {
				var body map[string]any
				if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
					t.Fatalf("non-JSON error body: %s", rec.Body)
				}
				if err := errSchema.VisitJSON(body); err != nil {
					t.Fatalf("error body violates contract: %v", err)
				}
				if body["code"] != "NOT_FOUND" || body["correlation_id"] != hdrID {
					t.Fatalf("unexpected error body %v (header id %s)", body, hdrID)
				}
				return
			}
			route, params, err := router.FindRoute(req)
			if err != nil {
				t.Fatal(err)
			}
			in := &openapi3filter.RequestValidationInput{Request: req, PathParams: params, Route: route,
				Options: &openapi3filter.Options{AuthenticationFunc: openapi3filter.NoopAuthenticationFunc}}
			out := &openapi3filter.ResponseValidationInput{RequestValidationInput: in, Status: rec.Code,
				Header: rec.Header(), Body: io.NopCloser(bytes.NewReader(rec.Body.Bytes()))}
			if err := openapi3filter.ValidateResponse(context.Background(), out); err != nil {
				t.Fatalf("response violates contract: %v", err)
			}
		})
	}
}

func TestClientCorrelationIDIgnored(t *testing.T) {
	req := httptest.NewRequest(http.MethodGet, "/v1/healthz", nil)
	req.Header.Set("X-Correlation-ID", "attacker-controlled")
	rec := httptest.NewRecorder()
	Routes(quiet).ServeHTTP(rec, req)
	got := rec.Header().Get("X-Correlation-ID")
	if got == "attacker-controlled" || !regexp.MustCompile(`^[0-9a-f]{32}$`).MatchString(got) {
		t.Fatalf("correlation id %q not server-generated", got)
	}
}

func TestPanicBecomesStandardError(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/boom", func(http.ResponseWriter, *http.Request) { panic("secret detail") })
	rec := httptest.NewRecorder()
	guard(mux, quiet).ServeHTTP(rec, httptest.NewRequest("GET", "/v1/boom", nil))
	if rec.Code != 500 || bytes.Contains(rec.Body.Bytes(), []byte("secret")) ||
		!bytes.Contains(rec.Body.Bytes(), []byte(`"code":"INTERNAL"`)) {
		t.Fatalf("got %d %s", rec.Code, rec.Body)
	}
}
