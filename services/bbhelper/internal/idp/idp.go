// Package idp obtains DPoP-bound access tokens from the dev Keycloak realm.
//
// Users log in with the authorization-code flow + PKCE S256 and a loopback redirect
// (RFC 8252); the password grant is disabled on every client of the dev realm. The admin
// service account uses client credentials.
package idp

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/opentdf/platform/sdk"
	"golang.org/x/oauth2"
	"golang.org/x/oauth2/clientcredentials"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
)

var (
	// ErrRejected means the IdP refused the credentials (wrong, disabled, revoked).
	ErrRejected = errors.New("identity provider rejected credentials")
	// ErrUnavailable means the IdP could not be reached or answered abnormally.
	ErrUnavailable = errors.New("identity provider unavailable")
)

// NewDPoPKey returns a fresh in-memory ES256 key.
func NewDPoPKey() (jwk.Key, error) { return dpop.NewKey() }

func dpopClient(key jwk.Key) (*http.Client, error) {
	// No redirects for the token endpoint either: a redirect would re-send the code,
	// verifier and DPoP proof to another URL.
	hc, err := sdk.NewDPoPValidationHTTPClient(&http.Client{Timeout: 15 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}, sdk.WithDPoPJWK(key))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return hc, nil
}

func classify(err error) error {
	var re *oauth2.RetrieveError
	if errors.As(err, &re) && re.Response != nil && re.Response.StatusCode >= 400 && re.Response.StatusCode < 500 {
		return fmt.Errorf("%w: %s", ErrRejected, re.ErrorCode)
	}
	return fmt.Errorf("%w: %v", ErrUnavailable, err)
}

// Agent completes the user-facing part of an authorization request: it is given the
// authorization URL and must make the user's browser visit it. bbhelper prints the URL;
// tests drive the real Keycloak login form (enttest). The agent never sees the code
// verifier, and the helper never sees the user's password.
type Agent func(ctx context.Context, authURL string) error

// PKCELogin runs the OAuth 2.0 authorization-code flow with PKCE S256 (RFC 7636) and a
// loopback redirect (RFC 8252 §7.3) on 127.0.0.1 with an ephemeral port. state is
// random and checked; the code is exchanged once, with the verifier, in a token request
// carrying a DPoP proof signed by key, so the token is bound (cnf.jkt) to key.
func PKCELogin(ctx context.Context, authEndpoint, tokenEndpoint, clientID string, key jwk.Key, agent Agent, opts ...oauth2.AuthCodeOption) (*oauth2.Token, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, fmt.Errorf("%w: loopback listener: %v", ErrUnavailable, err)
	}
	defer ln.Close()
	redirect := fmt.Sprintf("http://127.0.0.1:%d/callback", ln.Addr().(*net.TCPAddr).Port)
	cfg := oauth2.Config{
		ClientID:    clientID,
		Endpoint:    oauth2.Endpoint{AuthURL: authEndpoint, TokenURL: tokenEndpoint, AuthStyle: oauth2.AuthStyleInParams},
		RedirectURL: redirect,
		Scopes:      []string{"openid"},
	}
	verifier := oauth2.GenerateVerifier()
	sb := make([]byte, 24)
	if _, err := rand.Read(sb); err != nil {
		return nil, err
	}
	state := base64.RawURLEncoding.EncodeToString(sb)
	type result struct {
		code string
		err  error
	}
	ch := make(chan result, 1)
	srv := &http.Server{ReadHeaderTimeout: 5 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/callback" {
			http.NotFound(w, r)
			return
		}
		q := r.URL.Query()
		// A callback without our state is not the IdP answering our request (a stray or
		// forged request to the loopback port): ignore it and keep waiting.
		if subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.Error(w, "unexpected request", http.StatusBadRequest)
			return
		}
		var res result
		switch {
		case q.Get("error") != "":
			res.err = fmt.Errorf("%w: %s", ErrRejected, q.Get("error"))
		case q.Get("code") == "":
			res.err = fmt.Errorf("%w: no code", ErrRejected)
		default:
			res.code = q.Get("code")
		}
		select {
		case ch <- res:
		default: // only the first callback counts
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = io.WriteString(w, "BLACKBOX login finished; you can close this window.\n")
	})}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()
	authURL := cfg.AuthCodeURL(state, append([]oauth2.AuthCodeOption{oauth2.S256ChallengeOption(verifier)}, opts...)...)
	if err := agent(ctx, authURL); err != nil {
		return nil, fmt.Errorf("%w: login agent: %v", ErrRejected, err)
	}
	var res result
	select {
	case res = <-ch:
	case <-ctx.Done():
		return nil, fmt.Errorf("%w: %v", ErrUnavailable, ctx.Err())
	case <-time.After(5 * time.Minute):
		return nil, fmt.Errorf("%w: login timed out", ErrRejected)
	}
	if res.err != nil {
		return nil, res.err
	}
	hc, err := dpopClient(key)
	if err != nil {
		return nil, err
	}
	tok, err := cfg.Exchange(context.WithValue(ctx, oauth2.HTTPClient, hc), res.code, oauth2.VerifierOption(verifier))
	if err != nil {
		return nil, classify(err)
	}
	return tok, nil
}

// ClientCredentialsToken obtains a DPoP-bound service-account token.
func ClientCredentialsToken(ctx context.Context, tokenEndpoint, clientID, secret string, key jwk.Key) (*oauth2.Token, error) {
	hc, err := dpopClient(key)
	if err != nil {
		return nil, err
	}
	cfg := clientcredentials.Config{ClientID: clientID, ClientSecret: secret, TokenURL: tokenEndpoint, AuthStyle: oauth2.AuthStyleInParams}
	tok, err := cfg.Token(context.WithValue(ctx, oauth2.HTTPClient, hc))
	if err != nil {
		return nil, classify(err)
	}
	return tok, nil
}
