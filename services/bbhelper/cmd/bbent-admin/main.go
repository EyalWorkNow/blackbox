// Command bbent-admin administers the Enterprise dev slice. DEV ONLY.
//
//	bbent-admin provision --tenants <uuid>,<uuid> --assets <uuid>,<uuid>
//	        OpenTDF namespace, tenant/asset/classification attributes, claim-based subject mappings
//	bbent-admin revoke --tenant <uuid> --grant <uuid>
//	        BLACKBOX revocation: control plane db.Lifecycle.RevokeGrant (ledgered), mTLS client "bb-ent-admin"
//	bbent-admin device-state --tenant <uuid> --device <uuid> --state approved|suspended|revoked
//	bbent-admin device-list --tenant <uuid>
//	        device administration: mTLS client "bb-ent-admin" AND a tenant administrator's own login
//	        (Auth Code + PKCE via BB_AUTH_ENDPOINT/BB_CLIENT_ID; "BB_LOGIN_URL <url>" on stderr) whose
//	        DPoP-bound token + proof go with the request (approval ledgers the device digest)
//
// It authenticates as the bb-ent-admin service account (client credentials, DPoP-bound).
// OpenTDF policy calls use a control-plane-issued admin token (requested through the gateway,
// ADR-0011), because upstream KAS/policy trust only the control-plane issuer. Subject
// mappings are static and claim-based (.bb_tenant, .bb_asset, and .bb_clearance for every
// classification level): the per-user decision, including revocation, is the control plane's
// (bb.access_allowed); OpenTDF re-checks tenant/asset ABAC, classification ABAC against the
// asset's registered classification (the capability's bb_clearance), and the policy binding.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v2/jwk"
	"github.com/opentdf/platform/protocol/go/policy"
	"github.com/opentdf/platform/protocol/go/policy/attributes"
	"github.com/opentdf/platform/protocol/go/policy/namespaces"
	"github.com/opentdf/platform/protocol/go/policy/subjectmapping"
	"github.com/opentdf/platform/sdk"
	"golang.org/x/oauth2"

	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/audit"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/devtls"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/dpop"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/idp"
	"github.com/EyalWorkNow/blackbox/services/bbhelper/internal/profile"
)

const nsName = "blackbox.local"

var classLevels = []string{"restricted", "confidential", "internal", "public"} // HIERARCHY: highest first

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "bbent-admin:", err)
		os.Exit(2)
	}
}

type env struct {
	platform, tokenEndpoint, id, secret, auditPath string
}

func run() error {
	if len(os.Args) < 2 {
		return errors.New("usage: bbent-admin provision|revoke|device-state|device-list ...")
	}
	fs := flag.NewFlagSet(os.Args[1], flag.ContinueOnError)
	tenants := fs.String("tenants", "", "comma-separated tenant UUIDs")
	assets := fs.String("assets", "", "comma-separated control-plane asset UUIDs")
	grant := fs.String("grant", "", "control-plane grant UUID")
	tenant := fs.String("tenant", "", "tenant UUID")
	device := fs.String("device", "", "control-plane device UUID")
	state := fs.String("state", "", "device state: approved|suspended|revoked")
	if err := fs.Parse(os.Args[2:]); err != nil {
		return err
	}
	e := env{os.Getenv("BB_PLATFORM_URL"), os.Getenv("BB_TOKEN_ENDPOINT"), os.Getenv("BB_ADMIN_CLIENT_ID"), os.Getenv("BB_ADMIN_CLIENT_SECRET"), os.Getenv("BB_AUDIT_LOG")}
	if e.platform == "" || e.tokenEndpoint == "" || e.id == "" || e.secret == "" || e.auditPath == "" {
		return errors.New("BB_PLATFORM_URL, BB_TOKEN_ENDPOINT, BB_ADMIN_CLIENT_ID, BB_ADMIN_CLIENT_SECRET and BB_AUDIT_LOG are required")
	}
	if err := devtls.InstallDefault(os.Getenv("BB_CA_FILE")); err != nil {
		return err
	}
	if err := devtls.RequireHTTPS("BB_PLATFORM_URL", e.platform); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if os.Args[1] == "revoke" {
		return revoke(ctx, *tenant, *grant)
	}
	if os.Args[1] == "device-state" || os.Args[1] == "device-list" {
		if os.Args[1] == "device-state" && (!profile.ValidTenant(*device) || !slices.Contains([]string{"approved", "suspended", "revoked"}, *state)) {
			return errors.New("--device must be a lowercase UUID and --state approved|suspended|revoked")
		}
		return deviceAdmin(ctx, os.Args[1], *tenant, *device, *state)
	}
	key, err := dpop.NewKey()
	if err != nil {
		return err
	}
	kc, err := idp.ClientCredentialsToken(ctx, e.tokenEndpoint, e.id, e.secret, key)
	if err != nil {
		return err
	}
	switch os.Args[1] {
	case "provision":
		var ts, as []string
		for _, t := range strings.Split(*tenants, ",") {
			if !profile.ValidTenant(t) {
				return fmt.Errorf("invalid tenant %q", t)
			}
			ts = append(ts, t)
		}
		for _, a := range strings.Split(*assets, ",") {
			if !profile.ValidTenant(a) {
				return fmt.Errorf("invalid asset %q", a)
			}
			as = append(as, a)
		}
		sink, err := audit.NewJSONL(e.auditPath)
		if err != nil {
			return err
		}
		gwTok, err := adminToken(ctx, e.platform, kc.AccessToken, key)
		if err != nil {
			return err
		}
		// WithInsecurePlaintextConn only selects http.DefaultTransport (pinned to the dev CA above); the URL is https.
		s, err := sdk.New(e.platform, sdk.WithInsecurePlaintextConn(), sdk.WithDPoPJWK(key), sdk.WithTokenEndpoint(e.tokenEndpoint),
			sdk.WithOAuthAccessTokenSource(oauth2.StaticTokenSource(&oauth2.Token{AccessToken: gwTok, TokenType: "DPoP"})))
		if err != nil {
			return err
		}
		defer s.Close()
		return (&admin{s: s, sink: sink}).provision(ctx, ts, as)
	}
	return fmt.Errorf("unknown command %q", os.Args[1])
}

// call sends a DPoP-authenticated JSON request to the gateway.
func call(ctx context.Context, method, target, tok string, key jwk.Key, body any) ([]byte, error) {
	var rd io.Reader
	if body != nil {
		b, _ := json.Marshal(body)
		rd = bytes.NewReader(b)
	}
	req, err := http.NewRequestWithContext(ctx, method, target, rd)
	if err != nil {
		return nil, err
	}
	p, err := dpop.Proof(key, method, target, tok)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "DPoP "+tok)
	req.Header.Set("DPoP", p)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 20 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s %s: HTTP %d %s", method, target, resp.StatusCode, strings.TrimSpace(string(out)))
	}
	return out, nil
}

func adminToken(ctx context.Context, platform, kcTok string, key jwk.Key) (string, error) {
	out, err := call(ctx, http.MethodPost, platform+"/bb/v1/admin-token", kcTok, key, nil)
	if err != nil {
		return "", err
	}
	var r struct {
		AccessToken string `json:"access_token"`
	}
	if err := json.Unmarshal(out, &r); err != nil || r.AccessToken == "" {
		return "", errors.New("admin token response invalid")
	}
	return r.AccessToken, nil
}

type admin struct {
	s    *sdk.SDK
	sink audit.Sink
}

func (a *admin) provision(ctx context.Context, tenants, assets []string) error {
	nsID := ""
	nl, err := a.s.Namespaces.ListNamespaces(ctx, &namespaces.ListNamespacesRequest{})
	if err != nil {
		return fmt.Errorf("list namespaces: %w", err)
	}
	for _, n := range nl.GetNamespaces() {
		if n.GetName() == nsName {
			nsID = n.GetId()
		}
	}
	if nsID == "" {
		r, err := a.s.Namespaces.CreateNamespace(ctx, &namespaces.CreateNamespaceRequest{Name: nsName})
		if err != nil {
			return fmt.Errorf("create namespace: %w", err)
		}
		nsID = r.GetNamespace().GetId()
	}
	al, err := a.s.Attributes.ListAttributes(ctx, &attributes.ListAttributesRequest{Namespace: nsName})
	if err != nil {
		return fmt.Errorf("list attributes: %w", err)
	}
	existing := map[string]*policy.Attribute{}
	for _, at := range al.GetAttributes() {
		existing[at.GetName()] = at
	}
	if at, ok := existing["tenant"]; !ok {
		if _, err := a.s.Attributes.CreateAttribute(ctx, &attributes.CreateAttributeRequest{NamespaceId: nsID, Name: "tenant", Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF, Values: tenants}); err != nil {
			return fmt.Errorf("create tenant attribute: %w", err)
		}
	} else {
		have := map[string]bool{}
		for _, v := range at.GetValues() {
			have[v.GetValue()] = true
		}
		for _, t := range tenants {
			if !have[t] {
				if _, err := a.s.Attributes.CreateAttributeValue(ctx, &attributes.CreateAttributeValueRequest{AttributeId: at.GetId(), Value: t}); err != nil {
					return fmt.Errorf("create tenant value: %w", err)
				}
			}
		}
	}
	if err := a.ensureValues(ctx, nsID, existing["asset"], "asset", assets); err != nil {
		return err
	}
	if _, ok := existing["classification"]; !ok {
		if _, err := a.s.Attributes.CreateAttribute(ctx, &attributes.CreateAttributeRequest{NamespaceId: nsID, Name: "classification", Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_HIERARCHY, Values: classLevels}); err != nil {
			return fmt.Errorf("create classification attribute: %w", err)
		}
	}
	for _, t := range tenants {
		if err := a.ensureMapping(ctx, profile.TenantFQN(t), ".bb_tenant", t); err != nil {
			return err
		}
	}
	for _, as := range assets {
		if err := a.ensureMapping(ctx, profile.AssetFQN(as), ".bb_asset", as); err != nil {
			return err
		}
	}
	for _, l := range classLevels { // clearance = the asset's registered classification (HIERARCHY covers lower levels)
		if err := a.ensureMapping(ctx, profile.ClassificationFQN(l), ".bb_clearance", l); err != nil {
			return err
		}
	}
	fmt.Printf("provisioned namespace %s, tenants %v, assets %v, claim-based subject mappings\n", nsName, tenants, assets)
	return nil
}

func (a *admin) valueID(ctx context.Context, fqn string) (string, error) {
	r, err := a.s.Attributes.GetAttributeValuesByFqns(ctx, &attributes.GetAttributeValuesByFqnsRequest{Fqns: []string{fqn}})
	if err != nil {
		return "", fmt.Errorf("lookup %s: %w", fqn, err)
	}
	v := r.GetFqnAttributeValues()[fqn]
	if v.GetValue().GetId() == "" {
		return "", fmt.Errorf("attribute value %s not found", fqn)
	}
	return v.GetValue().GetId(), nil
}

// ensureMapping creates (once) a subject mapping on fqn: selector IN [value] -> read.
func (a *admin) ensureMapping(ctx context.Context, fqn, selector, value string) error {
	vid, err := a.valueID(ctx, fqn)
	if err != nil {
		return err
	}
	r, err := a.s.SubjectMapping.ListSubjectMappings(ctx, &subjectmapping.ListSubjectMappingsRequest{Pagination: &policy.PageRequest{Limit: 1000}})
	if err != nil {
		return fmt.Errorf("list subject mappings: %w", err)
	}
	for _, sm := range r.GetSubjectMappings() {
		if sm.GetAttributeValue().GetId() != vid {
			continue
		}
		for _, ss := range sm.GetSubjectConditionSet().GetSubjectSets() {
			for _, cg := range ss.GetConditionGroups() {
				for _, c := range cg.GetConditions() {
					if c.GetSubjectExternalSelectorValue() == selector && slices.Contains(c.GetSubjectExternalValues(), value) {
						return nil
					}
				}
			}
		}
	}
	scs := &subjectmapping.SubjectConditionSetCreate{SubjectSets: []*policy.SubjectSet{{
		ConditionGroups: []*policy.ConditionGroup{{
			BooleanOperator: policy.ConditionBooleanTypeEnum_CONDITION_BOOLEAN_TYPE_ENUM_AND,
			Conditions: []*policy.Condition{{
				SubjectExternalSelectorValue: selector,
				Operator:                     policy.SubjectMappingOperatorEnum_SUBJECT_MAPPING_OPERATOR_ENUM_IN,
				SubjectExternalValues:        []string{value},
			}},
		}},
	}}}
	cr, err := a.s.SubjectMapping.CreateSubjectMapping(ctx, &subjectmapping.CreateSubjectMappingRequest{
		AttributeValueId: vid, Actions: []*policy.Action{{Name: "read"}}, NewSubjectConditionSet: scs,
	})
	if err != nil {
		return fmt.Errorf("create subject mapping: %w", err)
	}
	// Static bootstrap policy, not a per-user grant. The shared-contract audit action list has
	// no policy-administration action yet (gap recorded in B-opentdf.md), so this is logged
	// to stdout only; per-user grant.create/grant.revoke are audited by the gateway.
	fmt.Printf("created subject mapping %s on %s (%s IN [%s])\n", cr.GetSubjectMapping().GetId(), fqn, selector, value)
	return nil
}

// ensureValues creates attribute name (rule ALL_OF) with values, or adds missing values.
func (a *admin) ensureValues(ctx context.Context, nsID string, at *policy.Attribute, name string, values []string) error {
	if at == nil {
		if _, err := a.s.Attributes.CreateAttribute(ctx, &attributes.CreateAttributeRequest{NamespaceId: nsID, Name: name, Rule: policy.AttributeRuleTypeEnum_ATTRIBUTE_RULE_TYPE_ENUM_ALL_OF, Values: values}); err != nil {
			return fmt.Errorf("create %s attribute: %w", name, err)
		}
		return nil
	}
	have := map[string]bool{}
	for _, v := range at.GetValues() {
		have[v.GetValue()] = true
	}
	for _, v := range values {
		if !have[v] {
			if _, err := a.s.Attributes.CreateAttributeValue(ctx, &attributes.CreateAttributeValueRequest{AttributeId: at.GetId(), Value: v}); err != nil {
				return fmt.Errorf("create %s value: %w", name, err)
			}
		}
	}
	return nil
}

// revoke asks the control plane to revoke one grant through the revocation ledger. The
// admin authenticates with its mTLS client certificate (BB_ADMIN_CERT/BB_ADMIN_KEY).
func revoke(ctx context.Context, tenant, grant string) error {
	if !profile.ValidTenant(tenant) || !profile.ValidTenant(grant) {
		return errors.New("--tenant and --grant must be lowercase UUIDs")
	}
	return controlAdmin(ctx, "/v1/admin/grants/revoke", map[string]string{"tenant": tenant, "grant": grant}, fmt.Sprintf("revoke tenant=%s grant=%s", tenant, grant))
}

// deviceAdmin logs the administrator in (their own PKCE login, DPoP key generated here) and
// calls the device administration endpoint with token + proof over the admin mTLS identity.
func deviceAdmin(ctx context.Context, cmd, tenant, device, state string) error {
	if !profile.ValidTenant(tenant) {
		return errors.New("--tenant must be a lowercase UUID")
	}
	gw := os.Getenv("BB_KAS_URL")
	if err := devtls.RequireHTTPS("BB_KAS_URL", gw); err != nil {
		return err
	}
	key, err := dpop.NewKey()
	if err != nil {
		return err
	}
	tok, err := idp.PKCELogin(ctx, os.Getenv("BB_AUTH_ENDPOINT"), os.Getenv("BB_TOKEN_ENDPOINT"), os.Getenv("BB_CLIENT_ID"), key,
		func(_ context.Context, u string) error {
			_, err := fmt.Fprintln(os.Stderr, "BB_LOGIN_URL "+u)
			return err
		})
	if err != nil {
		return fmt.Errorf("administrator login: %w", err)
	}
	// The proof's htu names the tenant (and device + target state): kascap.AdminDevicesPath.
	path := "/bb/v1/admin/devices/" + tenant
	if cmd == "device-list" {
		proof, err := dpop.Proof(key, http.MethodGet, gw+path, tok.AccessToken)
		if err != nil {
			return err
		}
		return controlAdminReq(ctx, http.MethodGet, "/v1/admin/devices/"+tenant+"?limit=200", nil,
			map[string]string{"Authorization": "DPoP " + tok.AccessToken, "DPoP": proof}, "device-list tenant="+tenant)
	}
	suffix := "/" + device + "/state/" + state
	proof, err := dpop.Proof(key, http.MethodPost, gw+path+suffix, tok.AccessToken)
	if err != nil {
		return err
	}
	b, _ := json.Marshal(map[string]string{"access_token": tok.AccessToken, "dpop": proof})
	return controlAdminReq(ctx, http.MethodPost, "/v1/admin/devices/"+tenant+suffix, b, nil,
		fmt.Sprintf("device-state tenant=%s device=%s state=%s", tenant, device, state))
}

// controlAdmin POSTs body to a control-plane admin endpoint over mTLS (client bb-ent-admin).
func controlAdmin(ctx context.Context, path string, body map[string]string, label string) error {
	if !profile.ValidTenant(body["tenant"]) {
		return errors.New("--tenant must be a lowercase UUID")
	}
	b, _ := json.Marshal(body)
	return controlAdminReq(ctx, http.MethodPost, path, b, nil, label)
}

func controlAdminReq(ctx context.Context, method, path string, b []byte, hdr map[string]string, label string) error {
	base := os.Getenv("BB_CONTROL_URL")
	if err := devtls.RequireHTTPS("BB_CONTROL_URL", base); err != nil {
		return err
	}
	tc, err := devtls.ClientConfig(os.Getenv("BB_CA_FILE"), os.Getenv("BB_ADMIN_CERT"), os.Getenv("BB_ADMIN_KEY"))
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, method, base+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{Timeout: 20 * time.Second, Transport: &http.Transport{TLSClientConfig: tc}}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s: HTTP %d %s", path, resp.StatusCode, strings.TrimSpace(string(out)))
	}
	fmt.Printf("%s -> %s\n", label, strings.TrimSpace(string(out)))
	return nil
}
