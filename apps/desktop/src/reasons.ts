// Fixed, app-owned copy for each bounded reason code (AR-3). The helper's own
// `message` is never rendered: only the reason code crosses into the UI.
export interface ReasonCopy {
  title: string;
  message: string;
}

const COPY: Record<string, ReasonCopy> = {
  AUTH_REQUIRED: {
    title: "Sign-in required",
    message: "You need to sign in to BLACKBOX before this file can be opened.",
  },
  SESSION_EXPIRED: {
    title: "Your session has expired",
    message: "Your sign-in is no longer valid and a new sign-in was not completed. Open the file again to sign in.",
  },
  ACCESS_DENIED: {
    title: "No access",
    message: "You do not have permission to open this file. Ask its owner for access.",
  },
  ACCESS_REVOKED: {
    title: "Access revoked",
    message: "Your access to this file was revoked. Ask its owner if you still need it.",
  },
  DEVICE_NOT_ENROLLED: {
    title: "This device is not enrolled",
    message: "Protected files open only on enrolled, approved devices. Enroll this device, then ask your administrator to approve it.",
  },
  DEVICE_UNAPPROVED: {
    title: "This device is not approved",
    message: "This device is enrolled but not approved (or its approval was suspended). Ask your administrator to approve it.",
  },
  DEVICE_REVOKED: {
    title: "This device key was revoked",
    message: "Your administrator revoked this device's key. You can generate a new device key and enroll it; an administrator has to approve it before files open again.",
  },
  DEVICE_KEY_UNAVAILABLE: {
    title: "Your system keychain is not available",
    message: "BLACKBOX keeps this device's key in your system keychain, which could not be opened. Unlock or set up the keychain (on Linux: a Secret Service such as GNOME Keyring), then try again.",
  },
  DEVICE_KEY_CORRUPT: {
    title: "This device's key is damaged",
    message: "The device key stored in your system keychain cannot be read. Generate a new device key and enroll it; an administrator has to approve it.",
  },
  DEVICE_LIMIT: {
    title: "Too many devices",
    message: "Your account has reached its device limit. Ask your administrator to remove an old device.",
  },
  MEMBERSHIP_INACTIVE: {
    title: "Your membership is not active",
    message: "Your account in this organization is suspended or was removed, so this device cannot be enrolled.",
  },
  OFFLINE: {
    title: "You are offline",
    message: "BLACKBOX cannot reach the access service. Check your network connection and try again. Nothing is stored for offline use.",
  },
  POLICY_EXPIRED: {
    title: "Access has expired",
    message: "Your access to this file has expired. Ask its owner to renew it.",
  },
  UNSUPPORTED_FORMAT: {
    title: "Unsupported file",
    message: "This file type cannot be shown in the BLACKBOX viewer.",
  },
  QUARANTINED: {
    title: "File quarantined",
    message: "This file has been quarantined and cannot be opened.",
  },
  DEPENDENCY_UNAVAILABLE: {
    title: "Cannot check access right now",
    message: "BLACKBOX could not verify access to this file. Try again later.",
  },
  UPLOAD_UNCONFIRMED: {
    title: "Upload not confirmed",
    message: "The connection dropped during the upload and BLACKBOX could not confirm that your document arrived. Check the document's versions in the Data Pool before uploading it again.",
  },
  CONFLICT: {
    title: "Upload refused",
    message: "The Data Pool refused this upload because the upload slot was already used. Start the upload again.",
  },
  INVALID_PATH: {
    title: "File cannot be opened",
    message: "This is not a BLACKBOX file that the viewer can open.",
  },
};

const FALLBACK: ReasonCopy = {
  title: "File cannot be opened",
  message: "This file cannot be opened right now.",
};

export function reasonCopy(code: string | undefined | null): ReasonCopy {
  if (typeof code !== "string") return FALLBACK;
  return Object.prototype.hasOwnProperty.call(COPY, code) ? COPY[code]! : FALLBACK;
}

/** Codes for which the denial screen offers device enrollment. */
export const ENROLLABLE = Object.freeze(["DEVICE_NOT_ENROLLED"]);
/** Codes for which the denial screen offers a NEW device key + enrollment (rotation). */
export const ROTATABLE = Object.freeze(["DEVICE_REVOKED", "DEVICE_KEY_CORRUPT"]);

export const KNOWN_REASON_CODES = Object.freeze(Object.keys(COPY));
