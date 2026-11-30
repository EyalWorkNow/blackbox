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
  | { status: "catalog"; generation: number; capture: CaptureStatus; tenants: CatalogTenant[] }
  | { status: "uploaded"; generation: number; capture: CaptureStatus; asset_id: string; version_seq: number }
  | {
      status: "enrolled";
      generation: number;
      capture: CaptureStatus;
      device_state: string;
      device: string;
      device_id: string;
    };

export interface CatalogAsset {
  id: string;
  name: string;
  classification: string;
  /** From the server when present: false = this user cannot open it (Open greyed out). */
  can_open?: boolean;
}
export interface CatalogTenant {
  tenant_id: string;
  tenant_slug: string;
  role: string;
  assets: CatalogAsset[];
  /** Set when this company's documents could not be listed (reason code). */
  notice?: string;
}

export interface ViewActions {
  pickFile: () => void;
  signOut: () => void;
  enrollDevice: () => void;
  /** Signs in if needed and shows the Data Pool catalog. */
  loadCatalog: () => void;
  /** Native PDF picker → encrypt in the helper → upload as a new version. */
  uploadDocument: (tenantId: string, assetId: string) => void;
  /** Opens the latest version of a Data Pool document. */
  openRemote: (tenantId: string, assetId: string) => void;
  /** Shows the connection settings screen. */
  showSettings: () => void;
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

function openLatest(t: CatalogTenant, a: CatalogAsset, actions: ViewActions): HTMLButtonElement {
  const b = actionButton("Open latest", "open-" + a.id, () => actions.openRemote(t.tenant_id, a.id), t.role === "owner" || t.role === "admin");
  if (a.can_open === false) {
    b.disabled = true;
    b.title = "You do not have access to open this document.";
  }
  return b;
}

function actionButton(label: string, testid: string, fn: () => void, secondary = false): HTMLButtonElement {
  const b = el("button", secondary ? "bb-button bb-secondary" : "bb-button", label);
  b.type = "button";
  b.dataset.testid = testid;
  b.addEventListener("click", fn);
  return b;
}

export function renderIdle(root: HTMLElement, state: { capture: CaptureStatus }, actions: ViewActions): void {
  reset(root);
  const wrap = el("section", "bb-center");
  wrap.append(
    el("h1", undefined, "BLACKBOX Viewer"),
    el("p", undefined, "Open a .blackbox file, or drop one onto this window."),
    openButton(actions, "Open file…"),
    actionButton("Upload protected document…", "upload", () => actions.loadCatalog()),
    actionButton("Open from Data Pool…", "data-pool", () => actions.loadCatalog()),
    actionButton("Connection settings", "settings", () => actions.showSettings(), true),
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

/** Data Pool catalog: per tenant the documents the user administers, each with "Upload new
 * version" (PDF, encrypted on this device) and "Open latest". Names are text only. */
export function renderCatalog(root: HTMLElement, state: { tenants: CatalogTenant[] }, actions: ViewActions): void {
  reset(root);
  const wrap = el("section", "bb-center bb-catalog");
  wrap.dataset.testid = "catalog";
  const h = el("h1", undefined, "Data Pool");
  h.tabIndex = -1;
  wrap.append(
    h,
    el("p", "bb-note", "Documents are encrypted on this device before upload; the server never receives the plaintext or the keys."),
  );
  if (state.tenants.length === 0) {
    wrap.append(el("p", "bb-reason", "No organization has shared documents with you yet."));
  }
  for (const t of state.tenants) {
    const sec = el("section", "bb-tenant");
    sec.append(el("h2", undefined, t.tenant_slug || t.tenant_id));
    if (t.notice === "CATALOG_TRUNCATED") {
      const n = el("p", "bb-reason", `Only the first ${t.assets.length} documents of this company are shown.`);
      n.dataset.testid = "tenant-notice";
      sec.append(n);
    } else if (t.notice) {
      const n = el("p", "bb-reason", `Documents of this company could not be listed: ${reasonCopy(t.notice).title}.`);
      n.dataset.testid = "tenant-notice";
      sec.append(n);
    } else if (t.assets.length === 0) sec.append(el("p", "bb-note", "No documents yet."));
    const list = el("ul", "bb-assets");
    for (const a of t.assets) {
      const li = el("li");
      li.dataset.asset = a.id;
      li.append(
        el("span", "bb-asset-name", a.name),
        el("span", "bb-code", ` (${a.classification})`),
        // Upload is offered only where the user administers documents (owner/admin);
        // members, auditors and guests (investors) open what the server lets them see.
        ...(t.role === "owner" || t.role === "admin"
          ? [actionButton("Upload new version…", "upload-" + a.id, () => actions.uploadDocument(t.tenant_id, a.id))]
          : []),
        openLatest(t, a, actions),
      );
      list.appendChild(li);
    }
    sec.append(list);
    wrap.append(sec);
  }
  wrap.append(openButton(actions, "Open a local file…"));
  root.appendChild(wrap);
  h.focus();
}

export function renderUploaded(
  root: HTMLElement,
  state: { asset_id: string; version_seq: number },
  actions: ViewActions,
): void {
  reset(root);
  const wrap = el("section", "bb-center");
  wrap.dataset.testid = "uploaded";
  const h = el("h1", undefined, "Protected document uploaded");
  h.tabIndex = -1;
  const msg = el("p", "bb-reason", `Stored as version ${state.version_seq}. Only the encrypted container left this device.`);
  msg.setAttribute("role", "status");
  wrap.append(h, msg, actionButton("Back to Data Pool", "back", () => actions.loadCatalog()));
  root.appendChild(wrap);
  h.focus();
}

export interface SettingsData {
  configured: boolean;
  control_url: string;
  gateway_url: string;
  auth_endpoint: string;
  token_endpoint: string;
  client_id: string;
  ca_file_name: string;
}

export interface SettingsActions {
  pickCa: () => Promise<string>;
  save: (v: Omit<SettingsData, "configured" | "ca_file_name">) => Promise<void>;
  cancel?: () => void;
}

const SETTINGS_FIELDS: [keyof Omit<SettingsData, "configured" | "ca_file_name">, string][] = [
  ["control_url", "Control API (https://host:port)"],
  ["gateway_url", "Key gateway (https://host:port)"],
  ["auth_endpoint", "Sign-in authorization endpoint (https URL)"],
  ["token_endpoint", "Sign-in token endpoint (https URL)"],
  ["client_id", "Sign-in client id"],
];

/** First-run / connection settings. Only public configuration; no secret is entered here. */
export function renderSettings(root: HTMLElement, data: SettingsData, act: SettingsActions): void {
  reset(root);
  const wrap = el("section", "bb-center bb-settings");
  wrap.dataset.testid = "settings-screen";
  const h = el("h1", undefined, data.configured ? "Connection settings" : "Set up BLACKBOX");
  h.tabIndex = -1;
  wrap.append(h, el("p", "bb-note", "Enter the addresses your administrator gave you. Nothing secret is stored here; the CA certificate pins every connection."));
  const form = el("form");
  const inputs: Record<string, HTMLInputElement> = {};
  for (const [k, label] of SETTINGS_FIELDS) {
    const l = el("label", "bb-field", label);
    const i = el("input");
    i.name = k;
    i.value = data[k];
    i.required = true;
    i.maxLength = 512;
    i.autocomplete = "off";
    i.spellcheck = false;
    // The viewer blocks text selection globally; inputs must stay editable.
    i.style.userSelect = "text";
    inputs[k] = i;
    l.append(i);
    form.append(l);
  }
  const ca = el("p", "bb-code", `CA certificate: ${data.ca_file_name || "not chosen"}`);
  ca.dataset.testid = "ca-name";
  const pick = actionButton("Choose CA certificate…", "pick-ca", () => {
    act.pickCa().then(
      (n) => {
        if (n) ca.textContent = `CA certificate: ${n}`;
      },
      (e: unknown) => {
        ca.textContent = `CA certificate refused: ${typeof e === "string" ? e : "not an acceptable CA certificate"}`;
      },
    );
  }, true);
  const err = el("p", "bb-reason");
  err.setAttribute("role", "alert");
  const save = el("button", "bb-button", "Save and restart");
  save.type = "submit";
  save.dataset.testid = "save-settings";
  form.append(ca, pick, err, save);
  form.addEventListener("submit", (e) => {
    e.preventDefault();
    const v = {
      control_url: inputs.control_url!.value.trim(),
      gateway_url: inputs.gateway_url!.value.trim(),
      auth_endpoint: inputs.auth_endpoint!.value.trim(),
      token_endpoint: inputs.token_endpoint!.value.trim(),
      client_id: inputs.client_id!.value.trim(),
    };
    act.save(v).catch((e: unknown) => {
      err.textContent = `Not saved: check ${typeof e === "string" ? e.replace(/[^a-z_]/g, "") : "the fields"} (https only, CA certificate required).`;
    });
  });
  wrap.append(form);
  if (act.cancel) wrap.append(actionButton("Cancel", "cancel-settings", act.cancel, true));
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
    case "catalog":
      renderCatalog(root, state, actions);
      return;
    case "uploaded":
      renderUploaded(root, state, actions);
      return;
    case "allowed":
      // handled by main.ts (needs bytes from the native side)
      return;
  }
}
