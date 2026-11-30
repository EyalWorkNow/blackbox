// DESKTOP-01 isolation hook. Second, independent allowlist in front of the
// native ACL: anything not on this list never leaves the WebView. Messages
// are dropped (the caller's promise never settles) rather than rewritten.
"use strict";
(function () {
  const ALLOWED = Object.freeze({
    get_state: ["{}"],
    pick_file: ["{}"],
    sign_out: ["{}"],
    enroll_device: ["{}"],
    take_document: ["token"],
    "plugin:event|listen": null,
    "plugin:event|unlisten": null,
  });
  const TOKEN = /^[0-9a-f]{32}$/;

  function isPlainObject(v) {
    return v !== null && typeof v === "object" && Object.getPrototypeOf(v) === Object.prototype;
  }

  function valid(msg) {
    if (!isPlainObject(msg) || typeof msg.cmd !== "string") return false;
    if (!Object.prototype.hasOwnProperty.call(ALLOWED, msg.cmd)) return false;
    const spec = ALLOWED[msg.cmd];
    if (spec === null) return true; // core event plugin: validated natively
    const p = msg.payload;
    if (!isPlainObject(p)) return false;
    const keys = Object.keys(p);
    if (spec[0] === "{}") return keys.length === 0;
    return keys.length === 1 && keys[0] === "token" && typeof p.token === "string" && TOKEN.test(p.token);
  }

  Object.defineProperty(window, "__TAURI_ISOLATION_HOOK__", {
    value: function (payload) {
      if (!valid(payload)) throw new Error("blocked by isolation allowlist");
      return payload;
    },
    writable: false,
    configurable: false,
  });
})();
