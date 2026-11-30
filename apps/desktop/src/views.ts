import catSvg from "./assets/cat.svg?raw";
import { reasonCopy } from "./reasons";
import { startWatermark } from "./watermark";

export type CaptureStatus = "active" | "unsupported" | "failed";

/** Mirror of the Rust `ViewState` DTO (src-tauri/src/state.rs). */
export type ViewState =
  | { status: "idle"; generation: number; capture: CaptureStatus }
  | { status: "opening"; generation: number; capture: CaptureStatus }
  | { status: "denied"; generation: number; capture: CaptureStatus; reason_code: string }
  | { status: "allowed"; generation: number; capture: CaptureStatus; session_id: string; token: string };

export interface ViewActions {
  pickFile: () => void;
  signOut: () => void;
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
  wrap.append(art, h, msg, code, el("p", "bb-note", "The file was not changed."), openButton(actions, "Open another file…"), signOutButton(actions));
  root.appendChild(wrap);
  h.focus();
}

export async function renderAllowed(
  root: HTMLElement,
  state: { session_id: string; capture: CaptureStatus },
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
    case "allowed":
      // handled by main.ts (needs bytes from the native side)
      return;
  }
}
