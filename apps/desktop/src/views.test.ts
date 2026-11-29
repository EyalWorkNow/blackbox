import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { KNOWN_REASON_CODES, reasonCopy } from "./reasons";
import { captureLabel, renderAllowed, renderDenied, renderIdle } from "./views";
import { nextPosition, startWatermark, watermarkText } from "./watermark";
import { installHardening, isBlockedShortcut } from "./hardening";

let root: HTMLElement;
const actions = { pickFile: vi.fn(), signOut: vi.fn() };

beforeEach(() => {
  document.body.innerHTML = "";
  root = document.createElement("main");
  document.body.appendChild(root);
  actions.pickFile.mockReset();
  actions.signOut.mockReset();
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

describe("allow view", () => {
  it("renders the document via the renderer, adds a watermark, zeroes the input", async () => {
    const bytes = new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d]);
    const seen: number[][] = [];
    const renderer = vi.fn(async (target: HTMLElement, b: Uint8Array) => {
      seen.push(Array.from(b));
      target.appendChild(document.createElement("canvas"));
      return () => undefined;
    });
    await renderAllowed(root, { session_id: "abc123", capture: "active" }, bytes, renderer);
    expect(renderer).toHaveBeenCalledOnce();
    expect(seen[0]).toEqual([0x25, 0x50, 0x44, 0x46, 0x2d]);
    expect(Array.from(bytes)).toEqual([0, 0, 0, 0, 0]);
    const wm = root.querySelector('[data-testid="watermark"]')!;
    expect(wm.getAttribute("aria-hidden")).toBe("true");
    expect(wm.textContent).toContain("session abc123");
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
  it("text carries session id and ISO timestamp", () => {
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
