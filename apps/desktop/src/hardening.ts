// Best-effort UI-level blocks. These reduce casual exfiltration only; the
// native side (WebView2 settings) and the verification matrix say what holds.

const BLOCKED_KEYS = new Set(["p", "s", "c", "x", "a", "u", "i", "j"]);

export function isBlockedShortcut(e: KeyboardEvent): boolean {
  if (e.key === "F12" || e.key === "PrintScreen") return true;
  const mod = e.ctrlKey || e.metaKey;
  return mod && BLOCKED_KEYS.has(e.key.toLowerCase());
}

export function installHardening(win: Window & typeof globalThis = window): void {
  const doc = win.document;
  const prevent = (e: Event) => e.preventDefault();
  doc.addEventListener("contextmenu", prevent, { capture: true });
  doc.addEventListener("dragstart", prevent, { capture: true });
  doc.addEventListener("copy", prevent, { capture: true });
  doc.addEventListener("cut", prevent, { capture: true });
  doc.addEventListener("selectstart", prevent, { capture: true });
  doc.addEventListener(
    "keydown",
    (e) => {
      if (isBlockedShortcut(e)) {
        e.preventDefault();
        e.stopPropagation();
      }
    },
    { capture: true },
  );
  // window.print() becomes a no-op; @media print in style.css blanks the page
  // for any print path that bypasses this (e.g. a host-level print command).
  try {
    Object.defineProperty(win, "print", { value: () => undefined, writable: false, configurable: true });
  } catch {
    /* already locked */
  }
}
