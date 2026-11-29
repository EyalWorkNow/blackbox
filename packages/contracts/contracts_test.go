package contracts

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/santhosh-tekuri/jsonschema/v6"
)

// Fixtures under testdata/audit/{valid,invalid}/ must accept/reject respectively.
func TestAuditEventSchema(t *testing.T) {
	// Run with and without format assertion: consumers may not enable it, and
	// the invalid fixtures must still be rejected.
	for _, assert := range []bool{true, false} {
		c := jsonschema.NewCompiler()
		if assert {
			c.AssertFormat()
		}
		sch, err := c.Compile("audit-event.schema.json")
		if err != nil {
			t.Fatal(err)
		}
		checkFixtures(t, sch)
	}
}

func checkFixtures(t *testing.T, sch *jsonschema.Schema) {
	t.Helper()
	for _, kind := range []string{"valid", "invalid"} {
		files, _ := filepath.Glob(filepath.Join("testdata", "audit", kind, "*.json"))
		if len(files) == 0 {
			t.Fatalf("no %s fixtures", kind)
		}
		for _, f := range files {
			t.Run(kind+"/"+filepath.Base(f), func(t *testing.T) {
				raw, _ := os.ReadFile(f)
				v, err := jsonschema.UnmarshalJSON(strings.NewReader(string(raw)))
				if err != nil {
					t.Fatal(err)
				}
				err = sch.Validate(v)
				if kind == "valid" && err != nil {
					t.Fatalf("rejected valid fixture: %v", err)
				}
				if kind == "invalid" && err == nil {
					t.Fatal("accepted invalid fixture")
				}
			})
		}
	}
}
