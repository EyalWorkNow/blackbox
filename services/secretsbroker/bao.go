package secretsbroker

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
)

// Call is a minimal OpenBao HTTP client (no SDK dependency). It returns the
// HTTP status; out is decoded only for 2xx responses.
func Call(ctx context.Context, hc *http.Client, addr, method, tok, path string, in, out any) (int, error) {
	var rd io.Reader
	if in != nil {
		bs, err := json.Marshal(in)
		if err != nil {
			return 0, err
		}
		rd = bytes.NewReader(bs)
	}
	req, err := http.NewRequestWithContext(ctx, method, strings.TrimRight(addr, "/")+"/v1/"+path, rd)
	if err != nil {
		return 0, err
	}
	if tok != "" {
		req.Header.Set("X-Vault-Token", tok)
	}
	resp, err := hc.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	bs, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return resp.StatusCode, err
	}
	if out != nil && len(bs) > 0 && resp.StatusCode < 300 {
		if err := json.Unmarshal(bs, out); err != nil {
			return resp.StatusCode, err
		}
	}
	return resp.StatusCode, nil
}

// LoginJWT exchanges a workload JWT for a vault token at the login endpoint
// of role's auth mount (JWTMount).
func LoginJWT(ctx context.Context, hc *http.Client, addr, role, jwt string) (token, accessor string, err error) {
	var out struct {
		Auth struct {
			ClientToken string `json:"client_token"`
			Accessor    string `json:"accessor"`
		} `json:"auth"`
	}
	code, err := Call(ctx, hc, addr, http.MethodPost, "", "auth/"+JWTMount(role)+"/login", map[string]string{"role": role, "jwt": jwt}, &out)
	if err != nil {
		return "", "", err
	}
	if code != http.StatusOK || out.Auth.ClientToken == "" {
		return "", "", errors.New("jwt login refused")
	}
	return out.Auth.ClientToken, out.Auth.Accessor, nil
}
