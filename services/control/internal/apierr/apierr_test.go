package apierr

import (
	"encoding/json"
	"net/http/httptest"
	"slices"
	"testing"

	"github.com/getkin/kin-openapi/openapi3"
)

const spec = "../../../../packages/contracts/openapi.yaml"

// The Go taxonomy and the published contract must list exactly the same codes.
func TestTaxonomyMatchesContract(t *testing.T) {
	doc, err := openapi3.NewLoader().LoadFromFile(spec)
	if err != nil {
		t.Fatal(err)
	}
	var inSpec []string
	for _, v := range doc.Components.Schemas["ErrorCode"].Value.Enum {
		inSpec = append(inSpec, v.(string))
	}
	var inGo []string
	for c := range Status {
		inGo = append(inGo, string(c))
		if public[c] == "" {
			t.Errorf("%s has no public message", c)
		}
	}
	slices.Sort(inSpec)
	slices.Sort(inGo)
	if !slices.Equal(inSpec, inGo) {
		t.Fatalf("contract %v != code %v", inSpec, inGo)
	}
}

func TestUnknownCodeFailsClosed(t *testing.T) {
	rec := httptest.NewRecorder()
	Write(rec, Code("SECRET_INTERNAL_DETAIL"), "c")
	var b Body
	_ = json.Unmarshal(rec.Body.Bytes(), &b)
	if rec.Code != 500 || b.Code != Internal || b.Message != "internal error" {
		t.Fatalf("got %d %+v", rec.Code, b)
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("error responses must not be cached")
	}
}
