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
  ACCESS_DENIED: {
    title: "Access denied",
    message: "You do not have permission to open this file. Ask its owner for access.",
  },
  DEVICE_UNAPPROVED: {
    title: "This device is not approved",
    message: "This file can only be opened on an approved device. Ask your administrator to approve this device.",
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

export const KNOWN_REASON_CODES = Object.freeze(Object.keys(COPY));
