// Package idp obtains DPoP-bound access tokens from the dev Keycloak realm.
//
// DEV ONLY: users use the OAuth 2.0 resource-owner password grant against a dev client
// with direct access grants enabled. The product desktop uses Auth Code + PKCE
// (bb-desktop); this exists only so the slice and its tests run headless. The admin
// service account uses client credentials.
package idp

import (
	"context"
	"errors"
	"fmt"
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
	hc, err := sdk.NewDPoPValidationHTTPClient(&http.Client{Timeout: 15 * time.Second}, sdk.WithDPoPJWK(key))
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

// PasswordToken performs a password grant whose token request carries a DPoP proof
// signed by key, so the token is bound (cnf.jkt) to key.
func PasswordToken(ctx context.Context, tokenEndpoint, clientID, username, password string, key jwk.Key) (*oauth2.Token, error) {
	hc, err := dpopClient(key)
	if err != nil {
		return nil, err
	}
	cfg := oauth2.Config{
		ClientID: clientID,
		Endpoint: oauth2.Endpoint{TokenURL: tokenEndpoint, AuthStyle: oauth2.AuthStyleInParams},
		Scopes:   []string{"openid"},
	}
	tok, err := cfg.PasswordCredentialsToken(context.WithValue(ctx, oauth2.HTTPClient, hc), username, password)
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
