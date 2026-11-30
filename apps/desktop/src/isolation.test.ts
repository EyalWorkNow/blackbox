import { describe, expect, it } from "vitest";
// The real isolation hook source, loaded into the jsdom window.
import code from "../isolation/index.js?raw";

(0, eval)(code);
type Hook = (p: unknown) => unknown;
const hook = (window as unknown as { __TAURI_ISOLATION_HOOK__: Hook }).__TAURI_ISOLATION_HOOK__;
const msg = (cmd: string, payload: unknown) => ({ cmd, callback: 1, error: 2, payload, options: undefined });
// Built at runtime so secret scanners see no high-entropy literal.
const TOKEN = "0a".repeat(16);

describe("isolation hook (DESKTOP-01)", () => {
  it("passes the app's own well-formed calls through unchanged", () => {
    for (const m of [
      msg("get_state", {}),
      msg("pick_file", {}),
      msg("sign_out", {}),
      msg("enroll_device", {}),
      msg("take_document", { token: TOKEN }),
      msg("plugin:event|listen", { event: "bb://state", target: { kind: "Any" }, handler: 3 }),
      msg("plugin:event|unlisten", { event: "bb://state", eventId: 1 }),
    ]) {
      expect(hook(m)).toBe(m);
    }
  });

  it("blocks unknown and plugin commands", () => {
    for (const cmd of ["read_file", "plugin:fs|read_file", "plugin:shell|open", "plugin:event|emit", "plugin:app|version", "__proto__", "constructor", "toString"]) {
      expect(() => hook(msg(cmd, {}))).toThrow(/blocked/);
    }
  });

  it("blocks malformed arguments", () => {
    for (const m of [
      msg("get_state", { x: 1 }),
      msg("get_state", null),
      msg("pick_file", []),
      msg("sign_out", { all: true }),
      msg("enroll_device", { path: "C:\\x.blackbox" }),
      msg("take_document", {}),
      msg("take_document", { token: TOKEN, path: "C:\\x" }),
      msg("take_document", { token: TOKEN.toUpperCase() }),
      msg("take_document", { token: 5 }),
      msg("take_document", Object.assign(Object.create({ token: TOKEN }), {})),
      null,
      "get_state",
      { cmd: 5 },
    ]) {
      expect(() => hook(m)).toThrow(/blocked/);
    }
  });

  it("cannot be replaced by page script", () => {
    const w = window as unknown as Record<string, unknown>;
    expect(() => {
      "use strict";
      w.__TAURI_ISOLATION_HOOK__ = (p: unknown) => p;
    }).toThrow();
    expect(w.__TAURI_ISOLATION_HOOK__).toBe(hook);
  });
});
