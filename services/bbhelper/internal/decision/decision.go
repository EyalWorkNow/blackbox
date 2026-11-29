// Package decision is the gateway's client for the control plane (services/control/cmd/bbkasdecide):
// the execution-time re-check of a capability (bb.access_allowed) and the relay of end-user proofs. It replaces the slice's former
// JSON grant store: the gateway holds no grant state and no database credentials, only
// an mTLS client certificate that the control plane accepts for these endpoints.
// Every failure is a deny; ErrPending marks the fail-closed "not reconciled" state.
package decision

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"time"
)

var (
	// ErrPending: the control plane refused to decide (authorization state not reconciled with the revocation ledger).
	ErrPending = errors.New("decision: authorization state not reconciled (fail closed)")
	// ErrUnavailable: transport error or an unexpected answer.
	ErrUnavailable = errors.New("decision: control plane unavailable")
)

// Decider answers the execution-time re-check for a capability (ADR-0011). The control
// plane takes subject, tenant and asset from the capability it signed, not from the gateway.
type Decider interface {
	Allowed(ctx context.Context, capability string) (bool, error)
}

// Client calls POST {BaseURL}/v1/kas/decision over mTLS.
type Client struct {
	BaseURL string
	HTTP    *http.Client
}

// New builds a client that trusts tc's roots and presents tc's certificate.
func New(baseURL string, tc *tls.Config) *Client {
	return &Client{BaseURL: baseURL, HTTP: &http.Client{Timeout: 5 * time.Second, Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true}}}
}

// Forward relays an end-user proof to a control-plane capability endpoint (ADR-0011) and
// returns the control plane's status and body unchanged. The gateway adds nothing the
// control plane trusts except its mTLS identity.
func (c *Client) Forward(ctx context.Context, path string, v any) (int, []byte, error) {
	b, _ := json.Marshal(v)
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+path, bytes.NewReader(b))
	if err != nil {
		return 0, nil, ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 16<<10))
	if err != nil {
		return 0, nil, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	return resp.StatusCode, body, nil
}

// Forwarder relays end-user proofs to the control plane.
type Forwarder interface {
	Forward(ctx context.Context, path string, v any) (int, []byte, error)
}

// Allowed returns true only for an explicit {"allow":true} with HTTP 200.
func (c *Client) Allowed(ctx context.Context, capability string) (bool, error) {
	b, _ := json.Marshal(map[string]string{"capability": capability})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.BaseURL+"/v1/kas/recheck", bytes.NewReader(b))
	if err != nil {
		return false, ErrUnavailable
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return false, fmt.Errorf("%w: %v", ErrUnavailable, err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	var out struct {
		Allow  *bool  `json:"allow"`
		Reason string `json:"reason"`
	}
	_ = json.Unmarshal(body, &out)
	switch {
	case resp.StatusCode == http.StatusOK && out.Allow != nil:
		return *out.Allow, nil
	case resp.StatusCode == http.StatusServiceUnavailable && out.Reason == "AUTHZ_PENDING":
		return false, ErrPending
	default:
		return false, fmt.Errorf("%w: HTTP %d %s", ErrUnavailable, resp.StatusCode, out.Reason)
	}
}
