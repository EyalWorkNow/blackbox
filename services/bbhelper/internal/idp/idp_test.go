package idp

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"
	"time"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
)

// A callback with the wrong state (stray or forged request to the loopback port) must
// not abort the login: the real IdP redirect that follows still completes it.
func TestMismatchedStateCallbackIsIgnored(t *testing.T) {
	var gotCode atomic.Value
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		gotCode.Store(r.PostForm.Get("code"))
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "DPoP", "expires_in": 300})
	}))
	defer tokenSrv.Close()
	key, _ := dpop.NewKey()
	var strayStatus int
	agent := func(_ context.Context, authURL string) error {
		u, _ := url.Parse(authURL)
		q := u.Query()
		cb := q.Get("redirect_uri")
		go func() {
			resp, err := http.Get(cb + "?state=forged&code=evil")
			if err == nil {
				strayStatus = resp.StatusCode
				resp.Body.Close()
			}
			resp, err = http.Get(cb + "?state=" + url.QueryEscape(q.Get("state")) + "&code=good")
			if err == nil {
				resp.Body.Close()
			}
		}()
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	tok, err := PKCELogin(ctx, "https://idp.invalid/auth", tokenSrv.URL, "c", key, agent)
	if err != nil {
		t.Fatalf("login aborted: %v", err)
	}
	if tok.AccessToken != "at" || gotCode.Load() != "good" {
		t.Fatalf("token=%q code=%v", tok.AccessToken, gotCode.Load())
	}
	if strayStatus != http.StatusBadRequest {
		t.Fatalf("stray callback status %d, want 400", strayStatus)
	}
}
