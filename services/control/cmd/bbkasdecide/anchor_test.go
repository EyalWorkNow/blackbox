package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/EyalWorkNow/blackbox/services/control/internal/checkpoint"
	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
)

// The decision and reconcile paths carry the anchor and never disable it when
// one is configured (ent mutants M11/M12 at unit level).
func TestAnchorWiredIntoDecisionsAndReconcile(t *testing.T) {
	an := &checkpoint.Anchor{}
	lc := decisionLifecycle(nil, nil, ledger.Store{}, an, false)
	if lc.Anchor != an || lc.DisableAnchor {
		t.Fatalf("serve decisions: anchor=%p disabled=%v", lc.Anchor, lc.DisableAnchor)
	}
	rec := anchoredReconciler(nil, nil, ledger.Store{}, "lid", an, false)
	if rec.Anchor != an || rec.DisableAnchor || rec.LedgerID != "lid" {
		t.Fatalf("reconcile: anchor=%p disabled=%v", rec.Anchor, rec.DisableAnchor)
	}
	if lc := decisionLifecycle(nil, nil, ledger.Store{}, nil, true); !lc.DisableAnchor {
		t.Fatal("dev opt-out not carried")
	}
}

type fakeStatus checkpoint.AnchorStatus

func (f fakeStatus) Status() checkpoint.AnchorStatus { return checkpoint.AnchorStatus(f) }

func TestReadyz(t *testing.T) {
	for _, c := range []struct {
		a    AnchorStatus
		code int
		want string
	}{
		{fakeStatus{Ready: true, Counter: 7, Seq: 3}, 200, "ok"},
		{fakeStatus{Error: checkpoint.ErrStale.Error() + ": 61s old"}, 503, "stale"},
		{fakeStatus{Error: checkpoint.ErrRolledBack.Error()}, 503, "denied"},
		{fakeStatus{}, 503, "denied"},
		{nil, 200, "disabled"},
	} {
		rr := httptest.NewRecorder()
		Readyz(c.a).ServeHTTP(rr, httptest.NewRequest(http.MethodGet, "/v1/readyz", nil))
		var out map[string]string
		_ = json.Unmarshal(rr.Body.Bytes(), &out)
		if rr.Code != c.code || out["anchor"] != c.want || len(out) != 1 {
			t.Fatalf("%+v -> %d %s", c.a, rr.Code, rr.Body)
		}
	}
}
