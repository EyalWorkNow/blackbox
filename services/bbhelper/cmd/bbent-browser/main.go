//go:build ent

// Command bbent-browser stands in for the user's system browser in automated desktop
// end-to-end runs (apps/desktop/scripts/e2e-real.sh). TEST TOOL, DEV ONLY, never bundled.
//
//	BB_CA_FILE=<dev CA> BB_E2E_USER=<name> BB_E2E_PASSWORD=<pw> bbent-browser <authorization URL>
//
// It loads the REAL Keycloak login page at the authorization URL the viewer would have
// opened, submits the credentials to the form action Keycloak rendered and follows the
// redirect to the helper's loopback callback. It never sees the PKCE verifier. Exit 0 only
// if the loopback callback answered "login finished".
package main

import (
	"fmt"
	"html"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/devtls"
)

var formRe = regexp.MustCompile(`<form[^>]*id="kc-form-login"[^>]*action="([^"]+)"`)

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: bbent-browser <authorization URL>")
		os.Exit(2)
	}
	if err := devtls.InstallDefault(os.Getenv("BB_CA_FILE")); err != nil {
		fmt.Fprintln(os.Stderr, "bbent-browser: trust anchor:", err)
		os.Exit(2)
	}
	if err := login(os.Args[1], os.Getenv("BB_E2E_USER"), os.Getenv("BB_E2E_PASSWORD")); err != nil {
		fmt.Fprintln(os.Stderr, "bbent-browser:", err)
		os.Exit(1)
	}
}

func login(authURL, user, pass string) error {
	jar, _ := cookiejar.New(nil)
	c := &http.Client{Jar: jar, Timeout: 20 * time.Second}
	resp, err := c.Get(authURL)
	if err != nil {
		return err
	}
	page, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	m := formRe.FindSubmatch(page)
	if m == nil {
		return fmt.Errorf("no login form (HTTP %d)", resp.StatusCode)
	}
	resp, err = c.PostForm(html.UnescapeString(string(m[1])), url.Values{"username": {user}, "password": {pass}, "credentialId": {""}})
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(b), "login finished") {
		return fmt.Errorf("login did not reach the loopback callback (HTTP %d)", resp.StatusCode)
	}
	return nil
}
