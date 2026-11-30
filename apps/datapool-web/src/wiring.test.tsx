// Every visible button on every page must do something real: call the API,
// change the page (navigation, confirmation, dialog), or be disabled with a
// visible label. A button that does nothing when clicked fails this test.
import { act, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "./App";
import { _setTokensForTest } from "./auth";
import { setTenant } from "./api";
import { ToastProvider } from "./ds";

const T = "11111111-1111-4111-8111-111111111111";
const ME_ID = "22222222-2222-4222-8222-222222222222";
const ASSET = "33333333-3333-4333-8333-333333333333";
const ROOM = "44444444-4444-4444-8444-444444444444";
const M2 = "55555555-5555-4555-8555-555555555555";
const asset = (lifecycle: string, hold = false) => ({
  id: ASSET, dataset_id: "d", folder_id: null, name: "cap.pdf", content_type: "application/pdf", classification: "confidential",
  lifecycle, owner_membership_id: ME_ID, tags: ["x"], provenance: { source: "manual" }, retention_until: null, legal_hold: hold,
  purge_after: lifecycle === "tombstoned" ? "2026-12-01T00:00:00Z" : null, created_at: "2026-11-30T00:00:00Z",
});
const room = { id: ROOM, workspace_id: "w", name: "Room A", state: "published", template: "investor_standard", nda_required: true,
  folders: [{ id: "f1", key: "financial", name: "Financial", position: 0 }], published_version: { id: "v1", seq: 1, published_at: "2026-11-30T00:00:00Z" },
  draft_version: { id: "v2", seq: 2, published_at: null } };

function routes(role: string, lifecycle = "active"): (url: string, method: string) => unknown {
  return (url, method) => {
    if (url === "/v1/me") return { memberships: [{ tenant_id: T, tenant_slug: "acme", membership_id: ME_ID, role }], account_code: "bbu1.code" };
    if (url === "/v1/healthz") return { status: "ok" };
    if (url === "/v1/workspaces") return { items: [{ id: "w", name: "main", ingestion_mode: "scanned" }] };
    if (url === "/v1/workspaces/w/ingestion-mode") return { id: "w", ingestion_mode: "opaque", previous: "scanned" };
    if (url === "/v1/datasets") return method === "POST" ? { id: "d2" } : { items: [{ id: "d", workspace_id: "w", name: "Series A", description: "", created_at: "", asset_count: 1 }] };
    if (url.startsWith("/v1/datasets/")) return { items: [{ id: "f", dataset_id: "d", parent_id: null, name: "Fin", asset_count: 1 }] };
    if (url.startsWith("/v1/assets?")) return { items: [asset("active")], total: 1 };
    if (url === `/v1/assets/${ASSET}/grants`) return method === "POST" ? {} : { items: [{ id: "g", asset_id: ASSET, membership_id: M2, actions: ["metadata"], expires_at: null, revoked_at: null }] };
    if (url === `/v1/assets/${ASSET}/versions`) return { items: [{ seq: 1, size_bytes: 2048, sha256: "a".repeat(64), state: "available", uploaded_at: "2026-11-30T00:00:00Z" }] };
    if (url.endsWith("/versions/latest/content")) return "ciphertext";
    if (url.startsWith(`/v1/assets/${ASSET}`)) return asset(lifecycle);
    if (url === "/v1/members") return { items: [{ membership_id: ME_ID, role, display_name: "Me", status: "active" }, { membership_id: M2, role: "member", display_name: "Ann", status: "active" }] };
    if (url.startsWith("/v1/members/")) return {};
    if (url === "/v1/rooms") return method === "POST" ? room : { items: [room] };
    if (url === `/v1/rooms/${ROOM}`) return room;
    if (url.startsWith(`/v1/rooms/${ROOM}/documents`)) return method === "POST" ? {} : { version: room.published_version, items: [{ asset_id: ASSET, folder_id: "f1", name: "cap.pdf", content_type: "application/pdf", classification: "confidential" }] };
    if (url === `/v1/rooms/${ROOM}/invitations`) return method === "POST" ? { id: "i", room_id: ROOM, email: "x@example.test", expires_at: "2026-12-01T00:00:00Z", token: "bbi1_" + "a".repeat(43) } : { items: [{ id: "i", email: "x@example.test", expires_at: "2026-12-01T00:00:00Z", status: "pending" }] };
    if (url === `/v1/rooms/${ROOM}/guests`) return { items: [{ membership_id: M2, display_name: "Ivy", role: "guest", status: "active", grant_id: "g2", expires_at: null, expired: false }] };
    if (url === `/v1/rooms/${ROOM}/questions`) return method === "POST" ? {} : { items: [{ id: "q", room_id: ROOM, asset_id: null, body: "Q?", mine: true, created_at: "", answers: [{ id: "a", question_id: "q", body: "A", approved: false, created_at: "" }] }] };
    if (url.startsWith("/v1/")) {
      if (url.startsWith("/v1/audit/events")) return url.includes("format=") ? "x" : { items: [{ event_id: "e", occurred_at: "2026-11-30T00:00:00Z", action: "room.publish", decision: "allow", actor: { type: "user", id: ME_ID }, target: { type: "room", id: ROOM }, correlation_id: "c" }] };
      if (url === "/v1/security/overview") return { tenant: { id: T, slug: "acme", state: "active", tombstone_retention_seconds: 0 }, authz_ready: true, counts: {}, supervisor: { kill_switch: true, audit_chain: true }, checked_at: "2026-11-30T00:00:00Z", rollback_anchor: "not_wired" };
      if (url === "/v1/devices") return { items: [{ id: "dv", membership_id: M2, key_thumbprint: "abcdefghijklmnopqrstu", state: "pending" }], admin_htu: "https://gw.test/bb/v1/admin/devices/" + T };
      if (url.startsWith("/v1/devices/dv/state/")) return { device_id: "dv", state: url.split("/").pop(), result: "ok" };
      if (url === "/v1/policies") return { items: [] };
      if (url === "/v1/security/agent-audit") return { configured: true, entries: 0, verified: true, head: null, error: null, recent: [] };
      return {};
    }
    return undefined;
  };
}

let calls = 0;
// location whose assign/replace are recorded instead of navigating (jsdom cannot)
function spyLocation(assign: ReturnType<typeof vi.fn>) {
  const real = window.location;
  const fake = { assign, replace: assign, reload: vi.fn() } as unknown as Location;
  for (const k of ["hash", "href", "origin", "search", "pathname", "host", "protocol"] as const) {
    Object.defineProperty(fake, k, { get: () => real[k], set: (v) => ((real as unknown as Record<string, unknown>)[k] = v) });
  }
  vi.spyOn(window, "location", "get").mockReturnValue(fake);
}

function mock(route: (url: string, method: string) => unknown) {
  calls = 0;
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    if (url === "/web-config.json") return new Response(JSON.stringify({ issuer: "http://idp.test/r", client_id: "c" }));
    calls++;
    const body = route(url, init?.method ?? "GET");
    if (body === undefined) return new Response(JSON.stringify({ code: "NOT_FOUND", message: "x", correlation_id: "c" }), { status: 404 });
    return new Response(typeof body === "string" ? body : JSON.stringify(body), { status: 200 });
  });
}

const pages: { name: string; role: string; hash: string; ready: string; lifecycle?: string }[] = [
  { name: "documents", role: "owner", hash: "#/documents", ready: "cap.pdf" },
  { name: "document (active)", role: "owner", hash: `#/documents/${ASSET}`, ready: "Who else can see this document" },
  { name: "document (tombstoned)", role: "owner", hash: `#/documents/${ASSET}`, ready: "Who else can see this document", lifecycle: "tombstoned" },
  { name: "rooms", role: "owner", hash: "#/rooms", ready: "Room A" },
  { name: "room (admin)", role: "owner", hash: `#/rooms/${ROOM}`, ready: "Ivy" },
  { name: "room (guest)", role: "guest", hash: `#/rooms/${ROOM}`, ready: "Financial" },
  { name: "team", role: "owner", hash: "#/team", ready: "Ann" },
  { name: "activity", role: "admin", hash: "#/activity", ready: "room.publish" },
  { name: "security", role: "owner", hash: "#/security", ready: "chain verified" },
  { name: "account", role: "member", hash: "#/account", ready: "Your account code" },
  { name: "invite", role: "guest", hash: "#/invite/bbi1_" + "a".repeat(43), ready: "Accept the invitation" },
];

async function mount(p: (typeof pages)[number]) {
  window.history.replaceState(null, "", "/" + p.hash);
  setTenant(null);
  _setTokensForTest("h.e30.s");
  const r = render(
    <ToastProvider>
      <App />
    </ToastProvider>,
  );
  await screen.findAllByText(p.ready, { exact: false });
  await act(() => new Promise((res) => setTimeout(res, 50)));
  return r;
}

describe("every visible button is wired or disabled with a label", () => {
  afterEach(() => {
    vi.restoreAllMocks();
    _setTokensForTest(null);
  });
  for (const p of pages) {
    it(p.name, async () => {
      mock(routes(p.role, p.lifecycle));
      const assign = vi.fn();
      spyLocation(assign);
      URL.createObjectURL = vi.fn(() => "blob:x");
      URL.revokeObjectURL = vi.fn();
      const first = await mount(p);
      const labels = first.container.ownerDocument.querySelectorAll("button");
      const n = labels.length;
      first.unmount();
      expect(n).toBeGreaterThan(0);
      for (let i = 0; i < n; i++) {
        vi.restoreAllMocks();
        mock(routes(p.role, p.lifecycle));
        const assign2 = vi.fn();
        spyLocation(assign2);
        const r = await mount(p);
        const b = r.container.ownerDocument.querySelectorAll("button")[i] as HTMLButtonElement | undefined;
        expect(b, `${p.name}: button #${i} not rendered the second time`).toBeTruthy();
        if (!b) continue;
        const label = (b.textContent ?? "").trim() || b.getAttribute("aria-label") || "";
        expect(label, `${p.name} button #${i} has no label`).not.toBe("");
        if (b.disabled) {
          r.unmount();
          continue;
        }
        const before = r.container.ownerDocument.body.innerHTML;
        const c0 = calls;
        const h0 = window.location.hash;
        await act(async () => {
          b.click();
          await new Promise((res) => setTimeout(res, 60));
        });
        const changed = calls > c0 || r.container.ownerDocument.body.innerHTML !== before || window.location.hash !== h0 || assign2.mock.calls.length > 0;
        expect(changed, `${p.name}: button “${label}” did nothing`).toBe(true);
        r.unmount();
      }
    }, 120_000);
  }
});
