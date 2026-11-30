import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { KNOWN_REASON_CODES, reasonCopy } from "./reasons";
import { captureLabel, renderAllowed, renderConfirmRotate, renderDenied, renderEnrolled, renderIdle } from "./views";
import { nextPosition, startWatermark, watermarkText } from "./watermark";
import { installHardening, isBlockedShortcut } from "./hardening";
import css from "./style.css?raw";

let root: HTMLElement;
const actions = { pickFile: vi.fn(), signOut: vi.fn(), enrollDevice: vi.fn() };

beforeEach(() => {
  document.body.innerHTML = "";
  root = document.createElement("main");
  document.body.appendChild(root);
  actions.pickFile.mockReset();
  actions.signOut.mockReset();
  actions.enrollDevice.mockReset();
});
afterEach(() => vi.useRealTimers());

describe("denial view", () => {
  it.each(KNOWN_REASON_CODES)("renders cat, title and alert message for %s", (code) => {
    renderDenied(root, { reason_code: code, capture: "unsupported" }, actions);
    const section = root.querySelector('[data-testid="denied"]') as HTMLElement;
    expect(section).not.toBeNull();
    expect(section.dataset.reason).toBe(code);
    const svg = section.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(svg!.getAttribute("role")).toBe("img");
    expect(svg!.querySelector("title")!.textContent).toMatch(/cat/i);
    const h1 = section.querySelector("h1")!;
    expect(h1.textContent).toBe(reasonCopy(code).title);
    expect(document.activeElement).toBe(h1);
    const alert = section.querySelector('[role="alert"]')!;
    expect(alert.textContent).toBe(reasonCopy(code).message);
    expect(section.textContent).toContain("The file was not changed.");
  });

  it("uses a generic message for unknown codes and never renders helper text", () => {
    renderDenied(root, { reason_code: "SOMETHING_NEW", capture: "unsupported" }, actions);
    expect(root.querySelector('[role="alert"]')!.textContent).toBe("This file cannot be opened right now.");
  });

  it("does not inject markup from the reason code", () => {
    renderDenied(root, { reason_code: '<img src=x onerror="alert(1)">', capture: "unsupported" }, actions);
    expect(root.querySelector("img")).toBeNull();
  });

  it("cat illustration is local: no external references in the SVG", () => {
    renderDenied(root, { reason_code: "ACCESS_DENIED", capture: "unsupported" }, actions);
    const html = root.querySelector(".bb-cat")!.innerHTML.replace('xmlns="http://www.w3.org/2000/svg"', "");
    expect(html).not.toMatch(/https?:|href=|xlink:|<image|<use|<script|url\(/i);
  });

  it("open-another button calls the native picker", () => {
    renderDenied(root, { reason_code: "ACCESS_DENIED", capture: "unsupported" }, actions);
    (root.querySelector("button") as HTMLButtonElement).click();
    expect(actions.pickFile).toHaveBeenCalledOnce();
  });

  it("sign-out button calls sign_out and nothing else", () => {
    renderDenied(root, { reason_code: "ACCESS_DENIED", capture: "unsupported" }, actions);
    (root.querySelector('[data-testid="sign-out"]') as HTMLButtonElement).click();
    expect(actions.signOut).toHaveBeenCalledOnce();
    expect(actions.pickFile).not.toHaveBeenCalled();
    renderIdle(root, { capture: "unsupported" }, actions);
    expect(root.querySelector('[data-testid="sign-out"]')).not.toBeNull();
  });
});

describe("denial states (DESKTOP-PRODUCT)", () => {
  // The states the product must tell apart, each with its own title and message.
  const STATES = {
    "no access": "ACCESS_DENIED",
    revoked: "ACCESS_REVOKED",
    "expired session": "SESSION_EXPIRED",
    "sign-in required": "AUTH_REQUIRED",
    offline: "OFFLINE",
    "device not enrolled": "DEVICE_NOT_ENROLLED",
    "device not approved": "DEVICE_UNAPPROVED",
    "device revoked": "DEVICE_REVOKED",
    "grant expired": "POLICY_EXPIRED",
  } as const;

  it("every state has a known code with a cat, and titles and messages are pairwise distinct", () => {
    const titles = new Set<string>();
    const messages = new Set<string>();
    for (const code of Object.values(STATES)) {
      expect(KNOWN_REASON_CODES).toContain(code);
      renderDenied(root, { reason_code: code, capture: "unsupported" }, actions);
      expect(root.querySelector(".bb-cat svg")).not.toBeNull();
      titles.add(root.querySelector("h1")!.textContent!);
      messages.add(root.querySelector('[role="alert"]')!.textContent!);
    }
    expect(titles.size).toBe(Object.keys(STATES).length);
    expect(messages.size).toBe(Object.keys(STATES).length);
  });

  it("offline message says nothing is kept for offline use", () => {
    expect(reasonCopy("OFFLINE").message).toMatch(/Nothing is stored for offline use/);
  });

  it("only a not-enrolled device is offered enrollment, and the button calls enroll_device", () => {
    renderDenied(root, { reason_code: "DEVICE_NOT_ENROLLED", capture: "unsupported" }, actions);
    (root.querySelector('[data-testid="enroll"]') as HTMLButtonElement).click();
    expect(actions.enrollDevice).toHaveBeenCalledOnce();
    for (const code of ["DEVICE_REVOKED", "DEVICE_UNAPPROVED", "ACCESS_DENIED", "OFFLINE"]) {
      renderDenied(root, { reason_code: code, capture: "unsupported" }, actions);
      expect(root.querySelector('[data-testid="enroll"]'), code).toBeNull();
    }
  });

  it("a revoked device or damaged key offers a NEW key + enrollment (rotation)", () => {
    for (const code of ["DEVICE_REVOKED", "DEVICE_KEY_CORRUPT"]) {
      renderDenied(root, { reason_code: code, capture: "unsupported" }, actions);
      const b = root.querySelector('[data-testid="rotate"]') as HTMLButtonElement;
      expect(b.textContent).toBe("Generate a new device key and enroll");
      b.click();
    }
    expect(actions.enrollDevice).toHaveBeenCalledTimes(2);
    expect(reasonCopy("DEVICE_REVOKED").message).toMatch(/generate a new device key/);
  });

  it("rotation lists the tenants whose approval would be lost and needs a second click", () => {
    renderConfirmRotate(root, { tenants: ["a1a1a1a1-0000-4000-8000-00000000000a", "b2b2b2b2-0000-4000-8000-00000000000b"], capture: "unsupported" }, actions);
    const s = root.querySelector('[data-testid="confirm-rotate"]') as HTMLElement;
    expect(s.querySelectorAll("li").length).toBe(2);
    expect(s.textContent).toContain("b2b2b2b2-0000-4000-8000-00000000000b");
    (root.querySelector('[data-testid="confirm-rotate-button"]') as HTMLButtonElement).click();
    expect(actions.enrollDevice).toHaveBeenCalledOnce();
  });

  it("enrollment result shows the device id and the pending state", () => {
    renderEnrolled(root, { device_state: "pending", device: "AbCd1234", device_id: "d4d4d4d4-0000-4000-8000-00000000000d", capture: "unsupported" }, actions);
    const s = root.querySelector('[data-testid="enrolled"]') as HTMLElement;
    expect(s.dataset.state).toBe("pending");
    expect(root.querySelector('[data-testid="key-thumbprint"]')!.textContent).toBe("Key thumbprint: AbCd1234");
    expect(s.textContent).toMatch(/compare it with them/);
    expect(root.querySelector('[data-testid="device-id"]')!.textContent).toBe("Device ID: d4d4d4d4-0000-4000-8000-00000000000d");
    expect(s.textContent).toMatch(/approve this device/);
  });
});

describe("allow view", () => {
  it("renders the document via the renderer, adds a watermark, zeroes the input", async () => {
    const bytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d]);
    const seen: number[][] = [];
    const renderer = vi.fn(async (target: HTMLElement, b: Uint8Array) => {
      seen.push(Array.from(b));
      target.appendChild(document.createElement("canvas"));
      return () => undefined;
    });
    await renderAllowed(root, { session_id: "abc123", capture: "active", user: "alice", device: "AbCd1234" }, bytes, renderer);
    expect(renderer).toHaveBeenCalledOnce();
    expect(seen[0]).toEqual([0x25, 0x50, 0x44, 0x46, 0x2d]);
    expect(Array.from(bytes)).toEqual([0, 0, 0, 0, 0]);
    const wm = root.querySelector('[data-testid="watermark"]')!;
    expect(wm.getAttribute("aria-hidden")).toBe("true");
    expect(wm.textContent).toContain("session abc123");
    // Per-user watermark: user, device and time are on every copy.
    const mover = root.querySelector(".bb-watermark-mover")!;
    expect(mover.textContent).toMatch(/^BLACKBOX · alice · device AbCd1234 · session abc123 · \d{4}-\d\d-\d\dT/);
    expect(wm.querySelectorAll(".bb-watermark-tile").length).toBeGreaterThanOrEqual(6);
    // It sits above the pages and does not take pointer events.
    expect(css).toMatch(/\.bb-watermark-layer \{[^}]*pointer-events: none[^}]*z-index: 10/);
    expect(root.querySelector('[data-testid="capture-status"]')!.textContent).toBe(captureLabel("active"));
  });

  it("idle view never claims capture protection when unsupported", () => {
    renderIdle(root, { capture: "unsupported" }, actions);
    const t = root.querySelector('[data-testid="capture-status"]')!.textContent!;
    expect(t).toMatch(/not supported/);
    expect(t).not.toMatch(/is on/);
  });
});

describe("watermark", () => {
  it("text carries user, device, session id and ISO timestamp", () => {
    expect(watermarkText("s1", new Date("2026-11-29T10:00:00Z"), "alice", "AbCd1234")).toBe(
      "BLACKBOX · alice · device AbCd1234 · session s1 · 2026-11-29T10:00:00.000Z",
    );
    expect(watermarkText("s1", new Date("2026-11-29T10:00:00Z"))).toBe(
      "BLACKBOX · session s1 · 2026-11-29T10:00:00.000Z",
    );
  });

  it("position stays in bounds and varies", () => {
    const vals = [0, 0.999999, 0.5, 0.25];
    let i = 0;
    const r = () => vals[i++ % vals.length]!;
    const a = nextPosition(r);
    const b = nextPosition(r);
    for (const p of [a, b]) {
      expect(p.leftPct).toBeGreaterThanOrEqual(5);
      expect(p.leftPct).toBeLessThanOrEqual(85);
    }
    expect(a).not.toEqual(b);
  });

  it("moves and re-stamps on each tick", () => {
    vi.useFakeTimers();
    let t = Date.parse("2026-11-29T10:00:00Z");
    let r = 0.1;
    const stop = startWatermark(root, {
      sessionId: "s2",
      intervalMs: 1000,
      now: () => new Date(t),
      random: () => (r = (r + 0.37) % 1),
    });
    const mover = root.querySelector(".bb-watermark-mover") as HTMLElement;
    const first = { left: mover.style.left, text: mover.textContent };
    t += 1000;
    vi.advanceTimersByTime(1000);
    expect(mover.style.left).not.toBe(first.left);
    expect(mover.textContent).not.toBe(first.text);
    stop();
    expect(root.querySelector(".bb-watermark-layer")).toBeNull();
  });
});

describe("hardening", () => {
  it("blocks print/save/copy/devtools shortcuts", () => {
    const k = (key: string, ctrlKey = true) => new KeyboardEvent("keydown", { key, ctrlKey });
    expect(isBlockedShortcut(k("p"))).toBe(true);
    expect(isBlockedShortcut(k("S"))).toBe(true);
    expect(isBlockedShortcut(k("F12", false))).toBe(true);
    expect(isBlockedShortcut(k("ArrowDown", false))).toBe(false);
  });

  it("prevents context menu and makes window.print a no-op", () => {
    installHardening(window);
    const ev = new MouseEvent("contextmenu", { cancelable: true, bubbles: true });
    document.body.dispatchEvent(ev);
    expect(ev.defaultPrevented).toBe(true);
    const kd = new KeyboardEvent("keydown", { key: "p", ctrlKey: true, cancelable: true, bubbles: true });
    document.body.dispatchEvent(kd);
    expect(kd.defaultPrevented).toBe(true);
    expect(window.print()).toBeUndefined();
  });
});

describe("clipboard and print restrictions", () => {
  const fire = (ev: Event) => {
    document.body.dispatchEvent(ev);
    return ev.defaultPrevented;
  };

  it("copy, cut, select and drag are cancelled", () => {
    installHardening(window);
    for (const type of ["copy", "cut", "selectstart", "dragstart"]) {
      expect(fire(new Event(type, { cancelable: true, bubbles: true })), type).toBe(true);
    }
  });

  it("copy/cut/select-all/save/print shortcuts are cancelled on Ctrl and Cmd", () => {
    installHardening(window);
    for (const key of ["c", "x", "a", "s", "p", "C", "P"]) {
      for (const mod of [{ ctrlKey: true }, { metaKey: true }]) {
        expect(fire(new KeyboardEvent("keydown", { key, ...mod, cancelable: true, bubbles: true })), `${key} ${JSON.stringify(mod)}`).toBe(true);
      }
    }
    expect(fire(new KeyboardEvent("keydown", { key: "PrintScreen", cancelable: true, bubbles: true }))).toBe(true);
    expect(fire(new KeyboardEvent("keydown", { key: "c", cancelable: true, bubbles: true }))).toBe(false);
  });

  it("window.print cannot be restored by page script", () => {
    installHardening(window);
    expect(window.print()).toBeUndefined();
    expect(() => {
      "use strict";
      (window as unknown as { print: unknown }).print = () => "printed";
    }).toThrow();
  });

  it("stylesheet blanks every print path and disables selection", () => {
    expect(css).toMatch(/@media print \{ body \* \{ display: none !important; \} \}/);
    expect(css).toMatch(/body \{ user-select: none; -webkit-user-select: none; \}/);
  });
});
