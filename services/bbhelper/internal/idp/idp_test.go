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

// The token endpoint client never follows a redirect: the client credentials (or an
// authorization code + verifier) and the DPoP proof are not re-sent to another URL.
func TestTokenRequestsDoNotFollowRedirects(t *testing.T) {
	var hits atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "DPoP", "expires_in": 300})
	}))
	defer other.Close()
	redir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/token", http.StatusTemporaryRedirect)
	}))
	defer redir.Close()
	key, _ := dpop.NewKey()
	if _, err := ClientCredentialsToken(context.Background(), redir.URL+"/token", "c", "s", key); err == nil {
		t.Fatal("a redirected token request succeeded")
	}
	if hits.Load() != 0 {
		t.Fatalf("redirect followed: %d request(s) reached the other server", hits.Load())
	}
}
