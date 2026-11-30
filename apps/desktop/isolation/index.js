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
    load_catalog: ["{}"],
    get_settings: ["{}"],
    pick_ca_file: ["{}"],
    take_document: ["token"],
    upload_document: ["tenant_id", "asset_id"],
    open_remote: ["tenant_id", "asset_id"],
    save_settings: ["auth_endpoint", "client_id", "control_url", "gateway_url", "token_endpoint"],
    "plugin:event|listen": null,
    "plugin:event|unlisten": null,
  });
  const TOKEN = /^[0-9a-f]{32}$/;
  const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;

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
    if (keys.length !== spec.length || !spec.every((k) => Object.prototype.hasOwnProperty.call(p, k) && typeof p[k] === "string")) return false;
    if (msg.cmd === "take_document") return TOKEN.test(p.token);
    if (msg.cmd === "save_settings") return spec.every((k) => p[k].length <= 512);
    return UUID.test(p.tenant_id) && UUID.test(p.asset_id);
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
