// Package tdfcheck is the control plane's copy of the BLACKBOX container
// profile check (bbx-tdf3-v1), used to validate a ciphertext upload BEFORE it
// is stored. It is the same logic and the SAME attribute scheme as
// services/bbhelper/internal/profile (separate Go module, internal package, so
// it cannot be imported); TestSameSchemeAsBBHelper fails if the two drift.
// It parses and bounds-checks only; it performs no cryptography and cannot
// see plaintext.
package tdfcheck

import (
	"archive/zip"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"strings"
)

// Namespace is the dev attribute namespace (shared contract v1 §4).
const Namespace = "https://blackbox.local"

const (
	// MaxManifestBytes bounds manifest.json (uncompressed and compressed).
	MaxManifestBytes = 1 << 20
	maxAttributes    = 8
	maxPolicyBytes   = 64 << 10
	manifestName     = "0.manifest.json"
	payloadName      = "0.payload"
)

var (
	// ErrFormat marks a container that is not a valid bbx-tdf3-v1 container.
	ErrFormat = errors.New("container does not match profile bbx-tdf3-v1")
	// ErrPolicy marks a missing, empty or non-conforming key-release policy.
	ErrPolicy = errors.New("key-release policy missing or not permitted")
)

var (
	uuidRe           = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	classifications  = map[string]bool{"public": true, "internal": true, "confidential": true, "restricted": true}
	tenantPrefix     = Namespace + "/attr/tenant/value/"
	assetPrefix      = Namespace + "/attr/asset/value/"
	classificationPr = Namespace + "/attr/classification/value/"
)

// TenantFQN and ClassificationFQN build attribute value FQNs.
func TenantFQN(tenant string) string        { return tenantPrefix + tenant }
func ClassificationFQN(level string) string { return classificationPr + level }
func AssetFQN(asset string) string          { return assetPrefix + asset }
func ValidTenant(t string) bool             { return uuidRe.MatchString(t) }
func ValidClassification(c string) bool     { return classifications[c] }

// Policy mirrors the JSON shape the upstream KAS decodes (service/kas/access/policy.go),
// so that the gateway and KAS interpret the same bytes the same way.
type Policy struct {
	UUID string `json:"uuid"`
	Body struct {
		DataAttributes []struct {
			Attribute string `json:"attribute"`
		} `json:"dataAttributes"`
		Dissem []string `json:"dissem"`
	} `json:"body"`
}

// Decision is the result of a successful policy check.
type Decision struct {
	Tenant         string
	Asset          string // control-plane bb.assets id; bound into the policy (policy binding)
	Classification string
}

// CheckPolicyB64 validates a base64 (std) encoded policy as carried in the
// manifest and in KAS rewrap requests.
func CheckPolicyB64(b64 string) (Decision, error) {
	if b64 == "" || len(b64) > maxPolicyBytes {
		return Decision{}, fmt.Errorf("%w: empty or oversized policy", ErrPolicy)
	}
	raw, err := base64.StdEncoding.DecodeString(b64)
	if err != nil {
		return Decision{}, fmt.Errorf("%w: policy not base64", ErrPolicy)
	}
	var p Policy
	if err := json.Unmarshal(raw, &p); err != nil {
		return Decision{}, fmt.Errorf("%w: policy not JSON", ErrPolicy)
	}
	return CheckPolicy(p)
}

// CheckPolicy enforces: at least one attribute; every attribute in the BLACKBOX
// namespace and of a known kind; exactly one tenant attribute (UUID value); exactly
// one asset attribute (UUID value, the control-plane asset id the key-release decision
// is made for); at most one classification attribute; empty dissem (upstream ignores it).
func CheckPolicy(p Policy) (Decision, error) {
	var d Decision
	attrs := p.Body.DataAttributes
	if len(attrs) == 0 {
		return d, fmt.Errorf("%w: no data attributes", ErrPolicy)
	}
	if len(attrs) > maxAttributes {
		return d, fmt.Errorf("%w: too many attributes", ErrPolicy)
	}
	if len(p.Body.Dissem) != 0 {
		return d, fmt.Errorf("%w: dissem must be empty", ErrPolicy)
	}
	for _, a := range attrs {
		fqn := a.Attribute
		switch {
		case strings.HasPrefix(fqn, tenantPrefix):
			v := strings.TrimPrefix(fqn, tenantPrefix)
			if !uuidRe.MatchString(v) || d.Tenant != "" {
				return d, fmt.Errorf("%w: invalid or duplicate tenant attribute", ErrPolicy)
			}
			d.Tenant = v
		case strings.HasPrefix(fqn, assetPrefix):
			v := strings.TrimPrefix(fqn, assetPrefix)
			if !uuidRe.MatchString(v) || d.Asset != "" {
				return d, fmt.Errorf("%w: invalid or duplicate asset attribute", ErrPolicy)
			}
			d.Asset = v
		case strings.HasPrefix(fqn, classificationPr):
			v := strings.TrimPrefix(fqn, classificationPr)
			if !classifications[v] || d.Classification != "" {
				return d, fmt.Errorf("%w: invalid or duplicate classification attribute", ErrPolicy)
			}
			d.Classification = v
		default:
			return d, fmt.Errorf("%w: attribute outside BLACKBOX profile", ErrPolicy)
		}
	}
	if d.Tenant == "" {
		return d, fmt.Errorf("%w: tenant attribute missing", ErrPolicy)
	}
	if d.Asset == "" {
		return d, fmt.Errorf("%w: asset attribute missing", ErrPolicy)
	}
	return d, nil
}

// Manifest is the subset of the TDF3 manifest the profile checks.
type Manifest struct {
	EncryptionInformation struct {
		Type      string `json:"type"`
		Policy    string `json:"policy"`
		KeyAccess []struct {
			Type     string `json:"type"`
			URL      string `json:"url"`
			Protocol string `json:"protocol"`
			KID      string `json:"kid"`
			SplitID  string `json:"sid"`
		} `json:"keyAccess"`
	} `json:"encryptionInformation"`
	Payload struct {
		Type        string `json:"type"`
		URL         string `json:"url"`
		Protocol    string `json:"protocol"`
		MimeType    string `json:"mimeType"`
		IsEncrypted bool   `json:"isEncrypted"`
	} `json:"payload"`
	Assertions []struct {
		ID        string `json:"id"`
		Statement struct {
			Format string `json:"format"`
			Value  string `json:"value"`
		} `json:"statement"`
	} `json:"assertions"`
}

// Container is the validated, still-unauthenticated view of a container.
// Nothing in it is trusted until the SDK has verified integrity with the DEK.
type Container struct {
	Decision
	KASURL    string
	MimeType  string
	AssetID   string
	VersionID string
}

// MetaAssertionID is the assertion that carries non-secret asset/version IDs.
const MetaAssertionID = "bbx-meta"

// Meta is the statement value of the bbx-meta assertion.
type Meta struct {
	Profile   string `json:"profile"`
	AssetID   string `json:"asset_id"`
	VersionID string `json:"version_id"`
}

// ProfileName is the container profile identifier.
const ProfileName = "bbx-tdf3-v1"

// ValidateContainer checks a container before any network call: zip structure,
// manifest size bound, exactly one wrapped KAO whose URL is in the allowlist,
// a conforming policy, and the bbx-meta assertion.
func ValidateContainer(r io.ReaderAt, size int64, kasAllowlist []string) (Container, error) {
	var c Container
	zr, err := zip.NewReader(r, size)
	if err != nil {
		return c, fmt.Errorf("%w: not a zip container", ErrFormat)
	}
	var mf *zip.File
	seenPayload := false
	for _, f := range zr.File {
		switch f.Name {
		case manifestName:
			if mf != nil {
				return c, fmt.Errorf("%w: duplicate manifest", ErrFormat)
			}
			mf = f
		case payloadName:
			if seenPayload {
				return c, fmt.Errorf("%w: duplicate payload", ErrFormat)
			}
			seenPayload = true
		default:
			return c, fmt.Errorf("%w: unexpected entry", ErrFormat)
		}
	}
	if mf == nil || !seenPayload {
		return c, fmt.Errorf("%w: missing manifest or payload", ErrFormat)
	}
	if mf.UncompressedSize64 > MaxManifestBytes || mf.CompressedSize64 > MaxManifestBytes {
		return c, fmt.Errorf("%w: manifest too large", ErrFormat)
	}
	rc, err := mf.Open()
	if err != nil {
		return c, fmt.Errorf("%w: manifest unreadable", ErrFormat)
	}
	raw, err := io.ReadAll(io.LimitReader(rc, MaxManifestBytes+1))
	_ = rc.Close()
	if err != nil || len(raw) > MaxManifestBytes {
		return c, fmt.Errorf("%w: manifest unreadable", ErrFormat)
	}
	var m Manifest
	if err := json.Unmarshal(raw, &m); err != nil {
		return c, fmt.Errorf("%w: manifest not JSON", ErrFormat)
	}
	ei := m.EncryptionInformation
	if ei.Type != "split" || len(ei.KeyAccess) != 1 {
		return c, fmt.Errorf("%w: exactly one key access object required", ErrFormat)
	}
	kao := ei.KeyAccess[0]
	if kao.Type != "wrapped" || kao.Protocol != "kas" || kao.KID == "" || kao.SplitID != "" {
		return c, fmt.Errorf("%w: key access object not permitted", ErrFormat)
	}
	if !contains(kasAllowlist, kao.URL) {
		return c, fmt.Errorf("%w: KAS URL not in allowlist", ErrFormat)
	}
	if m.Payload.URL != payloadName || m.Payload.Protocol != "zip" || !m.Payload.IsEncrypted {
		return c, fmt.Errorf("%w: payload reference not permitted", ErrFormat)
	}
	d, err := CheckPolicyB64(ei.Policy)
	if err != nil {
		return c, err
	}
	var meta *Meta
	for _, a := range m.Assertions {
		if a.ID != MetaAssertionID {
			continue
		}
		if meta != nil {
			return c, fmt.Errorf("%w: duplicate meta assertion", ErrFormat)
		}
		meta = &Meta{}
		if err := json.Unmarshal([]byte(a.Statement.Value), meta); err != nil {
			return c, fmt.Errorf("%w: meta assertion invalid", ErrFormat)
		}
	}
	if meta == nil || meta.Profile != ProfileName || !uuidRe.MatchString(meta.AssetID) || !uuidRe.MatchString(meta.VersionID) {
		return c, fmt.Errorf("%w: meta assertion missing or invalid", ErrFormat)
	}
	// The unencrypted meta assertion is informational; the policy (bound by the policy
	// binding) is authoritative. Refuse a container whose two disagree.
	if meta.AssetID != d.Asset {
		return c, fmt.Errorf("%w: meta asset differs from policy asset", ErrFormat)
	}
	return Container{Decision: d, KASURL: kao.URL, MimeType: m.Payload.MimeType, AssetID: meta.AssetID, VersionID: meta.VersionID}, nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}
