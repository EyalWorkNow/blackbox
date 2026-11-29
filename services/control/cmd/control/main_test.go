package main

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
	"github.com/getkin/kin-openapi/openapi3filter"
	"github.com/getkin/kin-openapi/routers/gorillamux"
)

// Every response the server produces must validate against the published contract.
func TestResponsesMatchContract(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile("../../../../packages/contracts/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := doc.Validate(context.Background()); err != nil {
		t.Fatalf("contract invalid: %v", err)
	}
	router, err := gorillamux.NewRouter(doc)
	if err != nil {
		t.Fatal(err)
	}
	h := Routes()
	idRe := regexp.MustCompile(`^[0-9a-f]{32}$`)

	cases := []struct {
		method, path string
		status       int
		inContract   bool
	}{
		{"GET", "/v1/healthz", 200, true},
		{"GET", "/v1/nope", 404, false},
		{"GET", "/healthz", 404, false},
		{"POST", "/v1/healthz", 404, false}, // wrong method reveals nothing
		{"GET", "/v1/../etc/passwd", 404, false},
	}
	for _, c := range cases {
		t.Run(c.method+" "+c.path, func(t *testing.T) {
			req := httptest.NewRequest(c.method, c.path, nil)
			rec := httptest.NewRecorder()
			h.ServeHTTP(rec, req)
			if rec.Code != c.status {
				t.Fatalf("status %d want %d body %s", rec.Code, c.status, rec.Body)
			}
			if !idRe.MatchString(rec.Header().Get("X-Correlation-ID")) {
				t.Fatal("missing server-generated correlation id")
			}
			if !c.inContract {
				if !bytes.Contains(rec.Body.Bytes(), []byte(`"code":"NOT_FOUND"`)) {
					t.Fatalf("non-standard error body %s", rec.Body)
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
	Routes().ServeHTTP(rec, req)
	if rec.Header().Get("X-Correlation-ID") == "attacker-controlled" {
		t.Fatal("client correlation id must not be reflected")
	}
}
