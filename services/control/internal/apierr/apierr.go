// Package apierr is the single error taxonomy for the public API.
// Codes must match components.schemas.ErrorCode in packages/contracts/openapi.yaml
// (enforced by contracts_test.go). Internal reasons never leave the process.
package apierr

import (
	"encoding/json"
	"net/http"
)

type Code string

const (
	AuthRequired          Code = "AUTH_REQUIRED"
	AccessDenied          Code = "ACCESS_DENIED"
	DeviceUnapproved      Code = "DEVICE_UNAPPROVED"
	PolicyExpired         Code = "POLICY_EXPIRED"
	UnsupportedFormat     Code = "UNSUPPORTED_FORMAT"
	Quarantined           Code = "QUARANTINED"
	Conflict              Code = "CONFLICT"
	QuotaExceeded         Code = "QUOTA_EXCEEDED"
	DependencyUnavailable Code = "DEPENDENCY_UNAVAILABLE"
	NotFound              Code = "NOT_FOUND"
	InvalidRequest        Code = "INVALID_REQUEST"
	Internal              Code = "INTERNAL"
)

// Status maps each code to exactly one HTTP status.
var Status = map[Code]int{
	AuthRequired:          http.StatusUnauthorized,
	AccessDenied:          http.StatusForbidden,
	DeviceUnapproved:      http.StatusForbidden,
	PolicyExpired:         http.StatusForbidden,
	UnsupportedFormat:     http.StatusUnsupportedMediaType,
	Quarantined:           http.StatusLocked,
	Conflict:              http.StatusConflict,
	QuotaExceeded:         http.StatusTooManyRequests,
	DependencyUnavailable: http.StatusServiceUnavailable,
	NotFound:              http.StatusNotFound,
	InvalidRequest:        http.StatusBadRequest,
	Internal:              http.StatusInternalServerError,
}

// Body is the wire shape (components.schemas.Error).
type Body struct {
	Code          Code   `json:"code"`
	Message       string `json:"message"`
	CorrelationID string `json:"correlation_id"`
}

// public messages are fixed per code so callers cannot leak internal detail.
var public = map[Code]string{
	AuthRequired:          "authentication required",
	AccessDenied:          "access denied",
	DeviceUnapproved:      "device is not approved",
	PolicyExpired:         "access policy expired",
	UnsupportedFormat:     "unsupported format",
	Quarantined:           "content is quarantined",
	Conflict:              "conflict with current state",
	QuotaExceeded:         "quota exceeded",
	DependencyUnavailable: "dependency unavailable",
	NotFound:              "not found",
	InvalidRequest:        "invalid request",
	Internal:              "internal error",
}

// Write emits the error. Unknown codes collapse to INTERNAL (fail closed).
func Write(w http.ResponseWriter, c Code, correlationID string) {
	st, ok := Status[c]
	if !ok {
		c, st = Internal, http.StatusInternalServerError
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(st)
	_ = json.NewEncoder(w).Encode(Body{Code: c, Message: public[c], CorrelationID: correlationID})
}
