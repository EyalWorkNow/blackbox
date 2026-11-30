package db

import (
	"testing"

	"github.com/EyalWorkNow/blackbox/services/control/internal/ledger"
)

func TestDeviceVerdict(t *testing.T) {
	const tn, d1, d2 = "t", "d1", "d2"
	f := func(target, detail string) ledger.Fact {
		return ledger.Fact{TenantID: tn, Kind: ledger.DeviceState, TargetID: target, Detail: detail}
	}
	row := func(id, st string) deviceRow { return deviceRow{ID: id, State: st} }
	for _, c := range []struct {
		name  string
		rows  []deviceRow
		facts []ledger.Fact
		want  string
	}{
		{"no device", nil, nil, DeviceUnknown},
		{"enrolled, not approved", []deviceRow{row(d1, "pending")}, nil, DevicePending},
		{"approved in row and ledger", []deviceRow{row(d1, "approved")}, []ledger.Fact{f(d1, "approved")}, DeviceApproved},
		// A row edited outside the ledger never approves a device.
		{"row approved, no ledger entry", []deviceRow{row(d1, "approved")}, nil, DevicePending},
		{"ledger approved, row pending", []deviceRow{row(d1, "pending")}, []ledger.Fact{f(d1, "approved")}, DevicePending},
		{"revoked in ledger, row restored to approved", []deviceRow{row(d1, "approved")}, []ledger.Fact{f(d1, "approved"), f(d1, "revoked")}, DeviceRevoked},
		{"revoked is permanent in the ledger", []deviceRow{row(d1, "approved")}, []ledger.Fact{f(d1, "revoked"), f(d1, "approved")}, DeviceRevoked},
		{"revoked row", []deviceRow{row(d1, "revoked")}, []ledger.Fact{f(d1, "approved")}, DeviceRevoked},
		{"suspended", []deviceRow{row(d1, "approved")}, []ledger.Fact{f(d1, "approved"), f(d1, "suspended")}, DeviceSuspended},
		{"re-approved after suspension", []deviceRow{row(d1, "approved")}, []ledger.Fact{f(d1, "suspended"), f(d1, "approved")}, DeviceApproved},
		{"duplicate key rows: one revoked wins", []deviceRow{row(d1, "approved"), row(d2, "revoked")}, []ledger.Fact{f(d1, "approved")}, DeviceRevoked},
		{"fact from another tenant", []deviceRow{row(d1, "approved")}, []ledger.Fact{{TenantID: "x", Kind: ledger.DeviceState, TargetID: d1, Detail: "approved"}}, DeviceRevoked},
		{"unrelated facts ignored", []deviceRow{row(d1, "approved")}, []ledger.Fact{f(d1, "approved"), {TenantID: tn, Kind: ledger.GrantRevoke, TargetID: d1}}, DeviceApproved},
	} {
		if got := deviceVerdict(tn, c.rows, c.facts); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestKeyThumbprintIsRFC7638(t *testing.T) {
	// RFC 7638 §3.1 example key (RSA) and its published thumbprint.
	jwk := `{"e":"AQAB","kty":"RSA","n":"0vx7agoebGcQSuuPiLJXZptN9nndrQmbXEps2aiAFbWhM78LhWx4cbbfAAtVT86zwu1RK7aPFFxuhDR1L6tSoc_BJECPebWKRXjBZCiFV4n3oknjhMstn64tZ_2W-5JsGY4Hc5n9yBXArwl93lqt7_RN5w6Cf0h4QyQ5v-65YGjQR0_FDW2QvzqY368QQMicAtaSqzs8KJZgnYb9c7d0zgdAZHzu6qMQvRL5hajrn1n91CbOpbISD08qNLyrdkt-bFTWhAI4vMQFh6WeZu0fM4lFd2NcRwr3XPksINHaQ-G_xBniIqbw0Ls1jF44-csFCur-kEgU8awapJzKnqDKgw"}`
	if got := KeyThumbprint([]byte(jwk)); got != "NzbLsXh8uDCcd-6MNwXF4W_7noWXFZAfHkxZsRGC9Xs" {
		t.Fatalf("thumbprint %s", got)
	}
}
