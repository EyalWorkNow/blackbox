//go:build ent

package enttest

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/idp"
)

// The user's browser, for tests only: it loads the REAL Keycloak login page, submits the
// user's credentials to the form action Keycloak rendered, and follows the redirect to the
// loopback callback. It never sees the PKCE verifier (that stays in idp.PKCELogin).

var formRe = regexp.MustCompile(`<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"`)

func newBrowser(follow bool) *http.Client {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 20 * time.Second}
	if !follow {
		c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	}
	return c
}

// submitLogin loads authURL, posts the credentials and returns the final response
// (the redirect to the loopback callback when follow is false).
func submitLogin(c *http.Client, authURL, user, pass string) (*http.Response, error) {
	resp, err := c.Get(authURL)
	if err != nil {
		return nil, err
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == http.StatusFound || resp.StatusCode == http.StatusSeeOther {
		return resp, nil // existing SSO session (not used: fresh jar per login)
	}
	m := formRe.FindSubmatch(page)
	if m == nil {
		return nil, fmt.Errorf("no login form (HTTP %d): %s", resp.StatusCode, kcError(page))
	}
	form := url.Values{"username": {user}, "password": {pass}, "credentialId": {""}}
	return c.PostForm(html.UnescapeString(string(m[1])), form)
}

var kcErrRe = regexp.MustCompile(`(?s)id="kc-error-message".*?<p[^>]*>(.*?)</p>`)

func kcError(page []byte) string {
	if m := kcErrRe.FindSubmatch(page); m != nil {
		return strings.TrimSpace(html.UnescapeString(string(m[1])))
	}
	s := string(page)
	if len(s) > 120 {
		s = s[:120]
	}
	return s
}

// agentFor is an idp.Agent that logs user in through the real login form.
func agentFor(user, pass string) idp.Agent {
	return func(ctx context.Context, authURL string) error {
		resp, err := submitLogin(newBrowser(true), authURL, user, pass)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "login finished") {
			return fmt.Errorf("login did not reach the loopback callback (HTTP %d): %s", resp.StatusCode, kcError(b))
		}
		return nil
	}
}

// pkceToken logs user in with the full PKCE flow (same code as bbhelper) and a DPoP key.
func pkceToken(ctx context.Context, authEP, tokEP, client, user, pass string, key jwk.Key) (string, error) {
	tok, err := idp.PKCELogin(ctx, authEP, tokEP, client, key, agentFor(user, pass))
	if err != nil {
		return "", err
	}
	return tok.AccessToken, nil
}

// codeFor performs only the front-channel half: an authorization request with the given
// extra query parameters, login, and returns the authorization code (or the error the
// IdP returned). The redirect is not followed.
func codeFor(authEP, client, user, pass, redirect string, extra url.Values) (code, idpErr string, err error) {
	q := url.Values{"response_type": {"code"}, "client_id": {client}, "redirect_uri": {redirect}, "scope": {"openid"}, "state": {dpop.NewID()}}
	for k, v := range extra {
		q[k] = v
	}
	c := newBrowser(false)
	resp, err := c.Get(authEP + "?" + q.Encode())
	if err != nil {
		return "", "", err
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "" { // IdP refused before the login page
		u, _ := url.Parse(loc)
		return "", u.Query().Get("error") + ": " + u.Query().Get("error_description"), nil
	}
	m := formRe.FindSubmatch(page)
	if m == nil {
		return "", "error page: " + kcError(page), nil
	}
	resp, err = c.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {user}, "password": {pass}, "credentialId": {""}})
	if err != nil {
		return "", "", err
	}
	resp.Body.Close()
	u, err := url.Parse(resp.Header.Get("Location"))
	if err != nil || u.Host == "" {
		return "", "", errors.New("no redirect after login")
	}
	if e := u.Query().Get("error"); e != "" {
		return "", e, nil
	}
	return u.Query().Get("code"), "", nil
}

// exchange posts a raw token request (with a valid DPoP proof) and returns status + OAuth error.
func exchange(tokEP string, form url.Values, key jwk.Key) (int, string, string) {
	proof, _ := dpop.Proof(key, http.MethodPost, tokEP, "")
	req, _ := http.NewRequest(http.MethodPost, tokEP, strings.NewReader(form.Encode()))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("DPoP", proof)
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return -1, err.Error(), ""
	}
	defer resp.Body.Close()
	var out struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
		AccessToken string `json:"access_token"`
	}
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, strings.TrimSpace(out.Error + " " + out.Description), out.AccessToken
}
