package apierr

import "testing"

// FOUND-03 acceptance probe: must block merge. Never merge this branch.
func TestDeliberateFailure(t *testing.T) { t.Fatal("deliberate failure: branch protection probe") }
