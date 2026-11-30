import catSvg from "./assets/cat.svg?raw";
import { ENROLLABLE, ROTATABLE, reasonCopy } from "./reasons";
import { startWatermark } from "./watermark";

export type CaptureStatus = "active" | "unsupported" | "failed";

/** Mirror of the Rust `ViewState` DTO (src-tauri/src/state.rs). */
export type ViewState =
  | { status: "idle"; generation: number; capture: CaptureStatus }
  | { status: "opening"; generation: number; capture: CaptureStatus }
  | { status: "denied"; generation: number; capture: CaptureStatus; reason_code: string }
  | {
      status: "allowed";
      generation: number;
      capture: CaptureStatus;
      session_id: string;
      token: string;
      user: string;
      device: string;
    }
  | { status: "confirm_rotate"; generation: number; capture: CaptureStatus; tenants: string[] }
  | {
      status: "enrolled";
      generation: number;
      capture: CaptureStatus;
      device_state: string;
      device: string;
      device_id: string;
    };

export interface ViewActions {
  pickFile: () => void;
  signOut: () => void;
  enrollDevice: () => void;
}

/** Renders the PDF into `target`; returns a cleanup function. */
export type PdfRenderer = (target: HTMLElement, bytes: Uint8Array) => Promise<() => void>;

let cleanup: (() => void) | null = null;

function reset(root: HTMLElement): void {
  if (cleanup) {
    try {
      cleanup();
    } catch {
      /* ignore */
    }
    cleanup = null;
  }
  root.replaceChildren();
}

function el<K extends keyof HTMLElementTagNameMap>(tag: K, cls?: string, text?: string): HTMLElementTagNameMap[K] {
  const e = document.createElement(tag);
  if (cls) e.className = cls;
  if (text !== undefined) e.textContent = text;
  return e;
}

export function captureLabel(c: CaptureStatus): string {
  switch (c) {
    case "active":
      return "Screen-capture exclusion is on for this window (Windows API; not a guarantee against all capture).";
    case "failed":
      return "Screen-capture exclusion could not be applied to this window.";
    default:
      return "Screen-capture exclusion is not supported on this platform.";
  }
}

function captureBadge(c: CaptureStatus): HTMLElement {
  const b = el("p", `bb-capture bb-capture-${c}`, captureLabel(c));
  b.dataset.testid = "capture-status";
  return b;
}

function signOutButton(actions: ViewActions): HTMLButtonElement {
  const b = el("button", "bb-button bb-secondary", "Sign out");
  b.type = "button";
  b.dataset.testid = "sign-out";
  b.addEventListener("click", () => actions.signOut());
  return b;
}

function openButton(actions: ViewActions, label: string): HTMLButtonElement {
  const b = el("button", "bb-button", label);
  b.type = "button";
  b.addEventListener("click", () => actions.pickFile());
  return b;
}

export function renderIdle(root: HTMLElement, state: { capture: CaptureStatus }, actions: ViewActions): void {
  reset(root);
  const wrap = el("section", "bb-center");
  wrap.append(
    el("h1", undefined, "BLACKBOX Viewer"),
    el("p", undefined, "Open a .blackbox file, or drop one onto this window."),
    openButton(actions, "Open file…"),
    signOutButton(actions),
    captureBadge(state.capture),
  );
  root.appendChild(wrap);
}

export function renderOpening(root: HTMLElement): void {
  reset(root);
  const wrap = el("section", "bb-center");
  wrap.setAttribute("aria-busy", "true");
  const p = el("p", undefined, "Checking access…");
  p.setAttribute("role", "status");
  wrap.appendChild(p);
  root.appendChild(wrap);
}

export function renderDenied(
  root: HTMLElement,
  state: { reason_code: string; capture: CaptureStatus },
  actions: ViewActions,
): void {
  reset(root);
  const copy = reasonCopy(state.reason_code);
  const wrap = el("section", "bb-center bb-denied");
  wrap.dataset.testid = "denied";
  wrap.dataset.reason = state.reason_code;
  const art = el("div", "bb-cat");
  // Constant, bundled local asset (no network fetch, AR-3).
  art.innerHTML = catSvg;
  const h = el("h1", undefined, copy.title);
  h.id = "bb-denied-title";
  h.tabIndex = -1;
  const msg = el("p", "bb-reason", copy.message);
  msg.setAttribute("role", "alert");
  const code = el("p", "bb-code", `Reason code: ${state.reason_code}`);
  wrap.setAttribute("aria-labelledby", h.id);
  wrap.append(art, h, msg, code, el("p", "bb-note", "The file was not changed."));
  if (ENROLLABLE.includes(state.reason_code) || ROTATABLE.includes(state.reason_code)) {
    const rotate = ROTATABLE.includes(state.reason_code);
    const b = el("button", "bb-button", rotate ? "Generate a new device key and enroll" : "Enroll this device");
    b.type = "button";
    b.dataset.testid = rotate ? "rotate" : "enroll";
    b.addEventListener("click", () => actions.enrollDevice());
    wrap.append(b);
  }
  wrap.append(openButton(actions, "Open another file…"), signOutButton(actions));
  root.appendChild(wrap);
  h.focus();
}

export function renderConfirmRotate(
  root: HTMLElement,
  state: { tenants: string[]; capture: CaptureStatus },
  actions: ViewActions,
): void {
  reset(root);
  const wrap = el("section", "bb-center");
  wrap.dataset.testid = "confirm-rotate";
  const h = el("h1", undefined, "Replace this device key?");
  h.tabIndex = -1;
  const msg = el(
    "p",
    "bb-reason",
    `This device's key is enrolled in ${state.tenants.length} organization(s). A new key replaces it everywhere and has to be approved again by an administrator of each:`,
  );
  msg.setAttribute("role", "alert");
  const list = el("ul", "bb-code");
  for (const t of state.tenants) list.appendChild(el("li", undefined, t));
  const ok = el("button", "bb-button", "Replace the key and enroll");
  ok.type = "button";
  ok.dataset.testid = "confirm-rotate-button";
  ok.addEventListener("click", () => actions.enrollDevice());
  wrap.append(h, msg, list, ok, openButton(actions, "Cancel: open another file…"));
  root.appendChild(wrap);
  h.focus();
}

export function renderEnrolled(
  root: HTMLElement,
  state: { device_state: string; device: string; device_id: string; capture: CaptureStatus },
  actions: ViewActions,
): void {
  reset(root);
  const wrap = el("section", "bb-center");
  wrap.dataset.testid = "enrolled";
  wrap.dataset.state = state.device_state;
  const approved = state.device_state === "approved";
  const h = el("h1", undefined, approved ? "This device is approved" : "Device enrollment requested");
  h.tabIndex = -1;
  const msg = el(
    "p",
    "bb-reason",
    approved
      ? "You can open protected files on this device."
      : "Ask your administrator to approve this device, then open the file again.",
  );
  msg.setAttribute("role", "status");
  const id = el("p", "bb-code bb-device-id", `Device ID: ${state.device_id || "unknown"}`);
  id.dataset.testid = "device-id";
  const key = el("p", "bb-code bb-key-id", `Key thumbprint: ${state.device || "unknown"}`);
  key.dataset.testid = "key-thumbprint";
  wrap.append(
    h,
    msg,
    id,
    key,
    el("p", "bb-note", "Your administrator sees the same key thumbprint; compare it with them (by phone or in person) before they approve."),
    el("p", "bb-code", `State: ${state.device_state}`),
  );
  wrap.append(openButton(actions, "Open file…"), signOutButton(actions));
  root.appendChild(wrap);
  h.focus();
}

export async function renderAllowed(
  root: HTMLElement,
  state: { session_id: string; capture: CaptureStatus; user?: string; device?: string },
  bytes: Uint8Array,
  renderPdf: PdfRenderer,
  watermarkIntervalMs?: number,
): Promise<void> {
  reset(root);
  const frame = el("section", "bb-doc");
  frame.dataset.testid = "allowed";
  frame.setAttribute("aria-label", "Protected document");
  const pages = el("div", "bb-pages");
  frame.appendChild(pages);
  frame.appendChild(captureBadge(state.capture));
  root.appendChild(frame);
  const stopWatermark = startWatermark(frame, {
    sessionId: state.session_id,
    user: state.user ?? "",
    device: state.device ?? "",
    ...(watermarkIntervalMs !== undefined ? { intervalMs: watermarkIntervalMs } : {}),
  });
  let stopPdf: () => void = () => undefined;
  cleanup = () => {
    stopWatermark();
    stopPdf();
  };
  try {
    stopPdf = await renderPdf(pages, bytes);
  } finally {
    // Best-effort: drop our copy of the plaintext once handed to the renderer.
    if (bytes.buffer.byteLength > 0) bytes.fill(0);
  }
}

export function render(
  root: HTMLElement,
  state: ViewState,
  actions: ViewActions,
): void {
  switch (state.status) {
    case "idle":
      renderIdle(root, state, actions);
      return;
    case "opening":
      renderOpening(root);
      return;
    case "denied":
      renderDenied(root, state, actions);
      return;
    case "enrolled":
      renderEnrolled(root, state, actions);
      return;
    case "confirm_rotate":
      renderConfirmRotate(root, state, actions);
      return;
    case "allowed":
      // handled by main.ts (needs bytes from the native side)
      return;
  }
}
