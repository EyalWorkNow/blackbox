import { render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import axe from "axe-core";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { App, navFor } from "./App";
import { _setTokensForTest, configure } from "./auth";
import { setTenant } from "./api";

type Route = (url: string, init?: RequestInit) => { status: number; body: unknown } | undefined;

function mockApi(route: Route) {
  return vi.spyOn(globalThis, "fetch").mockImplementation(async (input, init) => {
    const url = String(input);
    if (url === "/web-config.json") return json(200, { issuer: "http://idp.test/realms/r", client_id: "bb-portal" });
    const r = route(url, init);
    if (!r) return json(404, { code: "NOT_FOUND", message: "not found", correlation_id: "c".repeat(32) });
    return json(r.status, r.body);
  });
}
const json = (status: number, body: unknown) => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });

async function noAxeViolations(el: Element) {
  const res = await axe.run(el, { rules: { "color-contrast": { enabled: false } } }); // jsdom has no layout
  expect(res.violations.map((v) => `${v.id}: ${v.nodes.map((n) => n.html).join(" | ")}`)).toEqual([]);
}

const T = "11111111-1111-4111-8111-111111111111";
const me = (role: string) => ({ memberships: [{ tenant_id: T, tenant_slug: "acme", membership_id: "22222222-2222-4222-8222-222222222222", role }], account_code: "bbu1.x" });

describe("navigation per role (the UI hides what the role cannot do)", () => {
  it("maps roles to pages", () => {
    expect(navFor("owner").map((n) => n.key)).toEqual(["documents", "rooms", "team", "activity", "security"]);
    expect(navFor("member").map((n) => n.key)).toEqual(["documents"]);
    expect(navFor("auditor").map((n) => n.key)).toEqual(["activity", "security"]);
    expect(navFor("guest").map((n) => n.key)).toEqual(["rooms"]);
  });
});

describe("App", () => {
  beforeEach(() => {
    configure({ issuer: "http://idp.test/realms/r", client_id: "bb-portal" });
    setTenant(null);
    window.history.replaceState(null, "", "/#/");
  });
  afterEach(() => {
    vi.restoreAllMocks();
    _setTokensForTest(null);
  });

  it("shows an accessible sign-in page when signed out", async () => {
    mockApi(() => undefined);
    const { container } = render(<App />);
    expect(await screen.findByRole("button", { name: "Sign in" })).toBeTruthy();
    await noAxeViolations(container);
  });

  it("member: no admin pages in the navigation, a typed-in admin page is refused, empty catalog state", async () => {
    _setTokensForTest("header.e30.sig");
    mockApi((url) => {
      if (url === "/v1/me") return { status: 200, body: me("member") };
      if (url === "/v1/datasets") return { status: 200, body: { items: [] } };
      if (url.startsWith("/v1/assets")) return { status: 200, body: { items: [], total: 0 } };
    });
    window.history.replaceState(null, "", "/#/documents");
    const { container } = render(<App />);
    expect(await screen.findByText("No datasets yet that you can see.")).toBeTruthy();
    const nav = screen.getByRole("navigation", { name: "Main" });
    expect(within(nav).queryByText("Team")).toBeNull();
    expect(within(nav).queryByText("Data rooms")).toBeNull();
    expect(screen.queryByRole("button", { name: "Create dataset" })).toBeNull();
    await noAxeViolations(container);
    window.location.hash = "#/team";
    expect(await screen.findByText("This page is not available for your role in this company.")).toBeTruthy();
  });

  it("admin documents page: loading, then data, with no accessibility violations", async () => {
    _setTokensForTest("header.e30.sig");
    const asset = {
      id: "33333333-3333-4333-8333-333333333333", dataset_id: "d", folder_id: null, name: "cap-table.xlsx", content_type: "application/pdf",
      classification: "confidential", lifecycle: "active", owner_membership_id: "o", tags: ["finance"], provenance: { source: "manual" },
      retention_until: "2031-01-01", legal_hold: true, purge_after: null, created_at: "2026-11-30T00:00:00Z",
    };
    const seen: string[] = [];
    mockApi((url, init) => {
      seen.push(`${init?.method ?? "GET"} ${url} ${(init?.headers as Record<string, string>)?.Authorization ?? ""}`);
      if (url === "/v1/me") return { status: 200, body: me("owner") };
      if (url === "/v1/datasets") return { status: 200, body: { items: [{ id: "d", workspace_id: "w", name: "Series A", description: "", created_at: "", asset_count: 1 }] } };
      if (url === "/v1/workspaces") return { status: 200, body: { items: [{ id: "w", name: "main", ingestion_mode: "scanned" }] } };
      if (url.startsWith("/v1/assets")) return { status: 200, body: { items: [asset], total: 1 } };
    });
    window.history.replaceState(null, "", "/#/documents");
    const { container } = render(<App />);
    expect(await screen.findByRole("link", { name: "cap-table.xlsx" })).toBeTruthy();
    expect(screen.getByText("legal hold")).toBeTruthy();
    expect(screen.getByText(/Encrypted file upload: Not available yet/)).toBeTruthy();
    expect(seen.every((s) => s.endsWith("Bearer header.e30.sig"))).toBe(true);
    await noAxeViolations(container);
  });

  it("search sends q and shows the empty result; API errors show the fixed message and reference", async () => {
    _setTokensForTest("header.e30.sig");
    const urls: string[] = [];
    mockApi((url) => {
      urls.push(url);
      if (url === "/v1/me") return { status: 200, body: me("admin") };
      if (url === "/v1/datasets") return { status: 503, body: { code: "DEPENDENCY_UNAVAILABLE", message: "x", correlation_id: "a".repeat(32) } };
      if (url === "/v1/workspaces") return { status: 200, body: { items: [] } };
      if (url.startsWith("/v1/assets")) return { status: 200, body: { items: [], total: 0 } };
    });
    window.history.replaceState(null, "", "/#/documents");
    render(<App />);
    expect(await screen.findByText(/temporarily unavailable/)).toBeTruthy();
    expect(screen.getByText(`Reference: ${"a".repeat(32)}`)).toBeTruthy();
    await userEvent.type(screen.getByLabelText("Search by name"), "board 50%");
    await userEvent.click(screen.getByRole("button", { name: "Search" }));
    expect(await screen.findByText("No document name contains “board 50%”.")).toBeTruthy();
    expect(urls).toContain("/v1/assets?q=board+50%25&limit=50");
  });

  it("agent audit without a Supervisor audit role shows 'not configured', not an outage (regression)", async () => {
    _setTokensForTest("header.e30.sig");
    mockApi((url) => {
      if (url === "/v1/me") return { status: 200, body: me("owner") };
      if (url === "/v1/security/agent-audit") return { status: 200, body: { configured: false, entries: 0, verified: false, head: null, error: null, recent: [] } };
      if (url === "/v1/security/overview")
        return { status: 200, body: { tenant: { id: T, slug: "acme", state: "active", tombstone_retention_seconds: 0 }, authz_ready: true, counts: {}, supervisor: { kill_switch: false, audit_chain: false }, checked_at: "2026-11-30T00:00:00Z", rollback_anchor: "not_wired" } };
      if (url.startsWith("/v1/")) return { status: 200, body: { items: [] } };
    });
    window.history.replaceState(null, "", "/#/security");
    const { container } = render(<App />);
    expect(await screen.findByText(/no agent audit chain to verify/)).toBeTruthy();
    expect(screen.queryByText(/temporarily unavailable/)).toBeNull();
    expect(screen.queryByText(/verification FAILED/)).toBeNull();
    await noAxeViolations(container);
  });

  it("device approval: the browser signs a proof for the gateway htu of exactly this device and state; the API relays it", async () => {
    _setTokensForTest("header.e30.sig");
    let sent: { url: string; body: { gateway_proof?: string } } | null = null;
    const D = "33333333-3333-4333-8333-333333333333";
    const htu = "https://gw.test/bb/v1/admin/devices/" + T;
    mockApi((url, init) => {
      if (url === "/v1/me") return { status: 200, body: me("admin") };
      if (url === "/v1/devices") return { status: 200, body: { items: [{ id: D, membership_id: T, key_thumbprint: "thumb-abcdef", state: "pending" }], admin_htu: htu } };
      if (url === `/v1/devices/${D}/state/approved`) {
        sent = { url, body: JSON.parse(String(init?.body)) };
        return { status: 200, body: { device_id: D, state: "approved", result: "approved" } };
      }
      if (url === "/v1/security/agent-audit") return { status: 200, body: { configured: false, entries: 0, verified: false, head: null, error: null, recent: [] } };
      if (url === "/v1/security/overview")
        return { status: 200, body: { tenant: { id: T, slug: "acme", state: "active", tombstone_retention_seconds: 0 }, authz_ready: true, counts: {}, supervisor: { kill_switch: false, audit_chain: false }, checked_at: "2026-11-30T00:00:00Z", rollback_anchor: "not_wired" } };
      if (url.startsWith("/v1/")) return { status: 200, body: { items: [] } };
    });
    window.history.replaceState(null, "", "/#/security");
    const { container } = render(<App />);
    expect(await screen.findByText("thumb-abcdef")).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Approve" }));
    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await vi.waitFor(() => expect(sent).not.toBeNull());
    const payload = JSON.parse(atob(sent!.body.gateway_proof!.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    expect(payload).toMatchObject({ htm: "POST", htu: `${htu}/${D}/state/approved` });
    await noAxeViolations(container);
  });

  it("encrypted uploads: an owner enables opaque ingestion for a workspace (PUT with the mode), with a confirmation", async () => {
    _setTokensForTest("header.e30.sig");
    let sent: { method?: string; body?: string } | null = null;
    mockApi((url, init) => {
      if (url === "/v1/me") return { status: 200, body: me("owner") };
      if (url === "/v1/workspaces") return { status: 200, body: { items: [{ id: "w1", name: "Board", ingestion_mode: "scanned" }] } };
      if (url === "/v1/workspaces/w1/ingestion-mode") {
        sent = { method: init?.method, body: String(init?.body) };
        return { status: 200, body: { id: "w1", ingestion_mode: "opaque", previous: "scanned" } };
      }
      if (url === "/v1/security/agent-audit") return { status: 200, body: { configured: false, entries: 0, verified: false, head: null, error: null, recent: [] } };
      if (url === "/v1/security/overview")
        return { status: 200, body: { tenant: { id: T, slug: "acme", state: "active", tombstone_retention_seconds: 0 }, authz_ready: true, counts: {}, supervisor: { kill_switch: false, audit_chain: false }, checked_at: "2026-11-30T00:00:00Z", rollback_anchor: "not_wired" } };
      if (url.startsWith("/v1/")) return { status: 200, body: { items: [] } };
    });
    window.history.replaceState(null, "", "/#/security");
    const { container } = render(<App />);
    await userEvent.click(await screen.findByRole("button", { name: "Enable encrypted uploads" }));
    expect(screen.getByText(/will not be able to scan their content/)).toBeTruthy();
    await userEvent.click(screen.getByRole("button", { name: "Confirm" }));
    await vi.waitFor(() => expect(sent).not.toBeNull());
    expect(sent!.method).toBe("PUT");
    expect(JSON.parse(sent!.body!)).toEqual({ mode: "opaque" });
    await noAxeViolations(container);
  });

  it("encrypted uploads: an admin sees the mode but cannot change it", async () => {
    _setTokensForTest("header.e30.sig");
    mockApi((url) => {
      if (url === "/v1/me") return { status: 200, body: me("admin") };
      if (url === "/v1/workspaces") return { status: 200, body: { items: [{ id: "w1", name: "Board", ingestion_mode: "opaque" }] } };
      if (url === "/v1/security/agent-audit") return { status: 200, body: { configured: false, entries: 0, verified: false, head: null, error: null, recent: [] } };
      if (url === "/v1/security/overview")
        return { status: 200, body: { tenant: { id: T, slug: "acme", state: "active", tombstone_retention_seconds: 0 }, authz_ready: true, counts: {}, supervisor: { kill_switch: false, audit_chain: false }, checked_at: "2026-11-30T00:00:00Z", rollback_anchor: "not_wired" } };
      if (url.startsWith("/v1/")) return { status: 200, body: { items: [] } };
    });
    window.history.replaceState(null, "", "/#/security");
    render(<App />);
    expect(await screen.findByText("encrypted (desktop)")).toBeTruthy();
    expect(screen.queryByRole("button", { name: /encrypted uploads|server scanning/ })).toBeNull();
  });

  it("guest whose access ended sees an explanation, not an error dump", async () => {
    _setTokensForTest("header.e30.sig");
    mockApi((url) => {
      if (url === "/v1/me") return { status: 200, body: me("guest") };
      return undefined; // every room call: NOT_FOUND
    });
    window.history.replaceState(null, "", "/#/rooms/44444444-4444-4444-8444-444444444444");
    const { container } = render(<App />);
    expect(await screen.findByText(/This room is not available to you/)).toBeTruthy();
    await noAxeViolations(container);
  });

  it("user without a company sees the account code and the onboarding label", async () => {
    _setTokensForTest("header.e30.sig");
    mockApi((url) => (url === "/v1/me" ? { status: 200, body: { memberships: [], account_code: "bbu1.abc" } } : undefined));
    const { container } = render(<App />);
    expect(await screen.findByDisplayValue("bbu1.abc")).toBeTruthy();
    expect(screen.getByText(/Company onboarding: Not available yet/)).toBeTruthy();
    await noAxeViolations(container);
  });
});
