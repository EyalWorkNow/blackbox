package pool

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"

	"github.com/jackc/pgx/v5"

	"github.com/EyalWorkNow/blackbox/services/control/internal/apierr"
	"github.com/EyalWorkNow/blackbox/services/control/internal/auth"
)

// DeviceAdmin relays device state changes from the web console to the device
// authority (bbkasdecide POST /v1/admin/devices/{tenant}/{device}/state/{state}),
// which stays the ONE place that changes device state. control adds nothing to
// the authorization: it presents the admin mTLS identity (Client, cert
// "bb-ent-admin") and forwards the administrator's own DPoP-bound access token
// and a DPoP proof the BROWSER signed for the gateway htu
// (HTUBase/{tenant}/{device}/state/{state}). bbkasdecide verifies the token,
// the proof (key, htu, ath, replay) and that the person is a ledger-verified
// administrator of the tenant, exactly as for the admin tool.
type DeviceAdmin struct {
	URL     string       // bbkasdecide base URL (https)
	HTUBase string       // gateway base URL: the htu origin of the administrator's proof
	Client  *http.Client // mTLS client (cert bb-ent-admin), trusting only the deployment CA
}

var deviceStates = []string{"approved", "suspended", "revoked"}

// adminHTU is the htu a browser proof must name for this tenant's device admin.
func (d *DeviceAdmin) adminHTU(tenant string) string {
	return strings.TrimSuffix(d.HTUBase, "/") + "/bb/v1/admin/devices/" + tenant
}

// POST /v1/devices/{id}/state/{state} {gateway_proof}: owner/admin, recent MFA,
// DPoP-bound session (the token is forwarded; a bearer token is refused).
func (s *Service) setDeviceState(ctx context.Context, tx pgx.Tx, a actor, w http.ResponseWriter, r *http.Request) error {
	if err := requireAdmin(a); err != nil {
		return err
	}
	device, err := pathID(r, "id")
	if err != nil {
		return err
	}
	state := r.PathValue("state")
	var in struct {
		GatewayProof string `json:"gateway_proof"`
	}
	if err := decode(r, &in); err != nil || !slices.Contains(deviceStates, state) || in.GatewayProof == "" || len(in.GatewayProof) > 4096 {
		return errInvalid
	}
	if s.DeviceAdmin == nil {
		return fail(apierr.DependencyUnavailable)
	}
	tok, scheme := auth.AccessToken(r)
	if scheme != "DPoP" || a.JKT == "" {
		return fail(apierr.AuthRequired) // the device authority needs the sender-constrained token
	}
	if err := requireStepUp(a); err != nil {
		return err
	}
	// The call to the device authority happens AFTER this transaction committed
	// (no connection or lock held during it). bbkasdecide's own ledger entry
	// (device.state) is the authoritative record of the change; the audit event
	// written afterwards (allow or deny, new transaction) is the console's record.
	tenant := a.TenantID
	a.fx.post = func(reqCtx context.Context, w http.ResponseWriter) error {
		// Once relayed, the outcome is recorded even if the client goes away:
		// neither the call nor the audit insert follows the request's cancellation.
		ctx := context.WithoutCancel(reqCtx)
		result, err := s.relayDeviceState(ctx, a, tok, tenant, device, state, in.GatewayProof)
		reason := ""
		if err != nil {
			reason = string(errCode(err))
		}
		if aerr := s.Scoper.InTenant(ctx, s.DB, tenant, func(tx pgx.Tx) error {
			return auditEvent(ctx, tx, a, "device.state_change", "device", device, reason)
		}); aerr != nil {
			s.Log.Error("device relay: audit event not written (bbkasdecide's ledger holds the change)", "correlation_id", a.Corr, "err", aerr)
			if err == nil {
				return aerr
			}
		}
		if err != nil {
			return err
		}
		writeJSON(w, http.StatusOK, map[string]any{"device_id": device, "state": state, "result": result})
		return nil
	}
	return nil
}

func (s *Service) relayDeviceState(ctx context.Context, a actor, tok, tenant, device, state, proof string) (string, error) {
	body, _ := json.Marshal(map[string]string{"access_token": tok, "dpop": proof})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimSuffix(s.DeviceAdmin.URL, "/")+"/v1/admin/devices/"+tenant+"/"+device+"/state/"+state, bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := s.DeviceAdmin.Client.Do(req)
	if err != nil {
		s.Log.Error("device authority unreachable", "correlation_id", a.Corr, "err", err)
		return "", fail(apierr.DependencyUnavailable)
	}
	defer res.Body.Close()
	var out struct {
		Result string `json:"result"`
	}
	_ = json.NewDecoder(io.LimitReader(res.Body, 4096)).Decode(&out)
	switch res.StatusCode {
	case http.StatusOK:
		return out.Result, nil
	case http.StatusBadRequest:
		return "", errInvalid
	case http.StatusUnauthorized:
		return "", fail(apierr.AuthRequired) // proof or token refused by the device authority
	case http.StatusForbidden:
		return "", errDenied // e.g. approving one's own device
	case http.StatusNotFound:
		return "", errNotFound
	default:
		return "", fail(apierr.DependencyUnavailable)
	}
}
