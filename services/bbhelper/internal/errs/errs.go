// Package errs maps outcomes to packages/contracts ErrorCode values with fixed
// public messages (shared contract v1 §6, §8). Messages never include details.
package errs

const (
	AuthRequired          = "AUTH_REQUIRED"
	AccessDenied          = "ACCESS_DENIED"
	PolicyExpired         = "POLICY_EXPIRED"
	UnsupportedFormat     = "UNSUPPORTED_FORMAT"
	DependencyUnavailable = "DEPENDENCY_UNAVAILABLE"
	InvalidRequest        = "INVALID_REQUEST"
	Internal              = "INTERNAL"
	// Desktop product codes (DESKTOP-PRODUCT): distinct messages in the viewer.
	AccessRevoked      = "ACCESS_REVOKED"      // the user's grant for this asset was revoked
	DeviceNotEnrolled  = "DEVICE_NOT_ENROLLED" // this device key is not registered
	DeviceUnapproved   = "DEVICE_UNAPPROVED"   // registered, not (or no longer) approved
	DeviceRevoked      = "DEVICE_REVOKED"      // this device was revoked (permanent)
	Offline            = "OFFLINE"             // the access service could not be reached
	DeviceLimit        = "DEVICE_LIMIT"        // enrollment: too many live devices
	MembershipInactive = "MEMBERSHIP_INACTIVE" // enrollment: membership suspended or removed
)

// Message returns the fixed public text for a code.
func Message(code string) string {
	switch code {
	case AuthRequired:
		return "Sign-in is required to open this file."
	case AccessDenied:
		return "You do not have access to this file."
	case PolicyExpired:
		return "Your access to this file has expired."
	case UnsupportedFormat:
		return "This file is not a valid BLACKBOX file."
	case DependencyUnavailable:
		return "The access service is unavailable. Try again later."
	case AccessRevoked:
		return "Your access to this file was revoked."
	case DeviceNotEnrolled:
		return "This device is not enrolled."
	case DeviceUnapproved:
		return "This device is not approved."
	case DeviceRevoked:
		return "This device was revoked."
	case Offline:
		return "The access service could not be reached."
	case InvalidRequest:
		return "This file failed an integrity check and cannot be opened."
	default:
		return "The file could not be opened."
	}
}
