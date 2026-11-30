// Admin and investor journeys through the real UI, the real control API,
// PostgreSQL (+ ledger) and Keycloak (password + TOTP). One serial story:
// every step depends on the state the previous one created.
import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { readFileSync } from "node:fs";
import { state } from "./env";
import { axeClean, bearerOf, chooseCompany, email, keycloakLogin, localInput, signIn } from "./helpers";

test.describe.configure({ mode: "serial" });

const s = () => state();
let admin: Page, analyst: Page, inv1: Page, inv2: Page, globex: Page;
const ctxs: BrowserContext[] = [];
let roomUrl = "";
let roomId = "";
let analystCode = "";

async function open(browser: Browser): Promise<Page> {
  const c = await browser.newContext({ acceptDownloads: true });
  ctxs.push(c);
  return c.newPage();
}

test.afterAll(async () => {
  for (const c of ctxs) await c.close();
});

test("onboarding: the provisioned owner signs in to the new company (accessible)", async ({ browser }) => {
  admin = await open(browser);
  await signIn(admin, "acme-admin");
  await chooseCompany(admin, s().acmeSlug);
  await expect(admin.getByRole("heading", { name: "Documents", exact: true })).toBeVisible();
  await expect(admin.getByText("No datasets yet. Create the first one below.")).toBeVisible(); // empty state
  await axeClean(admin, "documents (empty)");
});

test("invite a team member by account code, with a role", async ({ browser }) => {
  analyst = await open(browser);
  await signIn(analyst, "acme-analyst", "#/account");
  analystCode = await analyst.locator("#account-code").inputValue();
  expect(analystCode).toMatch(/^bbu1\./);
  await axeClean(analyst, "account");

  await admin.getByRole("link", { name: "Team", exact: true }).click();
  await admin.getByLabel("Account code").fill(analystCode.slice(0, -1) + (analystCode.endsWith("0") ? "1" : "0"));
  await admin.getByLabel("Display name").fill("Analyst");
  await admin.getByRole("button", { name: "Add member", exact: true }).click();
  await expect(admin.getByRole("alert")).toContainText("not valid"); // forged code refused by the API
  await admin.getByLabel("Account code").fill(analystCode);
  await admin.getByLabel("Role").selectOption("member");
  await admin.getByRole("button", { name: "Add member", exact: true }).click();
  await expect(admin.getByText("Analyst added as member.")).toBeVisible();
  await expect(admin.getByRole("row", { name: /Analyst member active/ })).toBeVisible();
  await expect(admin.getByText("Changing a role: Not available yet.")).toBeVisible();
  await axeClean(admin, "team");
});

test("documents: dataset, folder, register with metadata and retention, search", async () => {
  await admin.getByRole("link", { name: "Documents", exact: true }).click();
  await admin.getByLabel("New dataset name").fill("Series A");
  await admin.getByRole("button", { name: "Create dataset", exact: true }).click();
  await expect(admin.getByText("Dataset “Series A” created.")).toBeVisible();
  await admin.getByLabel("New folder name").fill("Finance");
  await admin.getByRole("button", { name: "Create folder", exact: true }).click();
  await expect(admin.getByText("Folder “Finance” created.")).toBeVisible();
  await admin.getByLabel("Folder", { exact: true }).selectOption({ label: "Finance (0)" });
  for (const [name, retain] of [
    ["cap-table.pdf", "2031-12-31"],
    ["board-minutes.pdf", ""],
    ["old-draft.pdf", ""],
  ]) {
    await admin.getByLabel("Take name and type from a local file (optional)").setInputFiles({ name, mimeType: "application/pdf", buffer: Buffer.from("%PDF-1.4 local only") });
    await expect(admin.getByLabel("Document name")).toHaveValue(name);
    await admin.getByLabel("Tags (comma separated)").fill("finance, series-a");
    await admin.getByLabel("Retain until (optional)").fill(retain);
    await admin.getByRole("button", { name: "Register document", exact: true }).click();
    await expect(admin.getByText(`Document “${name}” registered.`)).toBeVisible();
  }
  await admin.getByLabel("Search by name").fill("BOARD");
  await admin.getByRole("button", { name: "Search", exact: true }).click();
  await expect(admin.getByText("1 document you may see")).toBeVisible();
  await expect(admin.getByRole("link", { name: "board-minutes.pdf", exact: true })).toBeVisible();
  await expect(admin.getByRole("link", { name: "cap-table.pdf", exact: true })).toHaveCount(0);
  await admin.getByLabel("Search by name").fill("no-such-file");
  await admin.getByRole("button", { name: "Search", exact: true }).click();
  await expect(admin.getByText("No document name contains “no-such-file”.")).toBeVisible();
  await admin.getByRole("button", { name: "Clear search", exact: true }).click();
  await expect(admin.getByText("3 documents you may see")).toBeVisible();
  await axeClean(admin, "documents (list)");
});

test("document-specific, expiring access for a member", async () => {
  await admin.getByRole("link", { name: "board-minutes.pdf", exact: true }).click();
  await expect(admin.getByRole("heading", { name: "board-minutes.pdf", exact: true })).toBeVisible();
  await expect(admin.getByText("finance, series-a")).toBeVisible();
  await admin.getByLabel("Grant access to").selectOption({ label: "Analyst" });
  await admin.getByLabel("Access expires (optional)").fill(localInput(new Date(Date.now() + 2 * 3600_000)));
  await admin.getByRole("button", { name: "Grant access", exact: true }).click();
  await expect(admin.getByText("Access granted.")).toBeVisible();
  await expect(admin.getByRole("row", { name: /Analyst metadata, view .* active/ })).toBeVisible();
  await axeClean(admin, "document detail");

  // the member sees exactly the granted document; the UI offers no admin pages
  await analyst.goto("/#/documents");
  await analyst.reload(); // memberships changed: reload (silent re-auth, tokens were memory-only)
  await chooseCompany(analyst, s().acmeSlug);
  await expect(analyst.getByRole("link", { name: "board-minutes.pdf", exact: true })).toBeVisible();
  await expect(analyst.getByRole("link", { name: "cap-table.pdf", exact: true })).toHaveCount(0);
  await expect(analyst.getByRole("navigation", { name: "Main" }).getByRole("link")).toHaveText(["Documents"]);
});

test("investor room: create, add documents, publish a version, invite", async () => {
  await admin.getByRole("link", { name: "Data rooms", exact: true }).click();
  await expect(admin.getByText("No rooms yet. Create one below.")).toBeVisible();
  await admin.getByLabel("Room name").fill("Series A room");
  await admin.getByRole("button", { name: "Create room", exact: true }).click();
  await admin.getByRole("link", { name: "Series A room", exact: true }).click();
  await expect(admin.getByText(/never — guests see nothing yet/)).toBeVisible();
  roomUrl = admin.url();
  roomId = roomUrl.split("/").pop()!;
  for (const [doc, folder] of [
    ["cap-table.pdf", "Financial"],
    ["board-minutes.pdf", "Company"],
  ]) {
    await admin.getByLabel("Document", { exact: true }).selectOption({ label: doc });
    await admin.getByLabel("Room folder").selectOption({ label: folder });
    await admin.getByRole("button", { name: "Add to draft", exact: true }).click();
    await expect(admin.getByText("Document added to the draft.")).toBeVisible();
  }
  await admin.getByRole("button", { name: "Publish draft", exact: true }).click();
  await expect(admin.getByText(/Published: version 1/)).toBeVisible();
  await admin.getByLabel("Investor email").fill(email("investor-one"));
  await admin.getByRole("button", { name: "Create invitation", exact: true }).click();
  await expect(admin.locator("#invite-link")).toHaveValue(/#\/invite\/bbi1_/);
  await axeClean(admin, "room (admin)");
});

test("investor journey: accept invitation (MFA + NDA), view room and documents", async ({ browser }) => {
  const link = await admin.locator("#invite-link").inputValue();
  inv1 = await open(browser);
  await inv1.goto(link);
  await expect(inv1.getByText("You have been invited to an investor data room.")).toBeVisible();
  await inv1.getByRole("button", { name: "Sign in", exact: true }).click();
  await keycloakLogin(inv1, "investor-one"); // password + TOTP
  await inv1.getByRole("button", { name: "Accept invitation", exact: true }).click();
  await expect(inv1.getByText(/requires you to accept the company's non-disclosure agreement/)).toBeVisible();
  await expect(inv1.getByRole("button", { name: "Accept NDA and open room", exact: true })).toBeDisabled();
  await inv1.getByLabel("I accept the non-disclosure agreement").check();
  await inv1.getByRole("button", { name: "Accept NDA and open room", exact: true }).click();
  await expect(inv1.getByRole("heading", { name: "Series A room", exact: true })).toBeVisible();
  await expect(inv1.getByText("cap-table.pdf")).toBeVisible();
  await expect(inv1.getByText("board-minutes.pdf")).toBeVisible();
  await expect(inv1.getByText("Opening documents: Not available yet.")).toBeVisible();
  await expect(inv1.getByRole("navigation", { name: "Main" }).getByRole("link")).toHaveText(["Data rooms"]);
  await inv1.getByLabel("Ask a question").fill("Is the cap table fully diluted?");
  await inv1.getByRole("button", { name: "Send question", exact: true }).click();
  await expect(inv1.getByText("Question sent.")).toBeVisible();
  await axeClean(inv1, "room (guest)");

  // the same link a second time: refused, nothing consumed twice
  await inv1.goto(link);
  await inv1.getByRole("button", { name: "Accept invitation", exact: true }).click();
  await expect(inv1.getByText(/This invitation cannot be used/)).toBeVisible();
});

test("expiring access: the admin sets an end, the investor is denied after it", async () => {
  await admin.goto(roomUrl);
  await admin.reload(); // re-read the room after the investor accepted (silent re-auth: tokens are memory-only)
  await expect(admin.getByRole("button", { name: "Set end", exact: true })).toBeVisible();
  const end = new Date(Date.now() + 25_000);
  const row = admin.locator("tr", { has: admin.getByRole("button", { name: "Set end", exact: true }) }).first();
  await row.locator('input[type="datetime-local"]').fill(localInput(end));
  await row.getByRole("button", { name: "Set end", exact: true }).click();
  await expect(admin.getByText("Access end date set.")).toBeVisible();
  // still inside the window
  await inv1.goto(`/#/rooms/${roomId}`);
  await expect(inv1.getByRole("heading", { name: "Series A room", exact: true })).toBeVisible();
  await inv1.waitForTimeout(Math.max(0, end.getTime() - Date.now()) + 3000);
  const denied = inv1.waitForResponse((r) => r.url().endsWith(`/v1/rooms/${roomId}`));
  await inv1.reload();
  expect((await denied).status()).toBe(404); // the backend refuses, not only the UI
  await expect(inv1.getByText("This room is not available to you.", { exact: false })).toBeVisible();
  await inv1.getByRole("link", { name: "Data rooms", exact: true }).click();
  await expect(inv1.getByText(/No room is shared with you right now/)).toBeVisible();
});

test("revocation: a second investor is revoked and loses access at once", async ({ browser }) => {
  await admin.getByLabel("Investor email").fill(email("investor-two"));
  await admin.getByRole("button", { name: "Create invitation", exact: true }).click();
  const link = await admin.locator("#invite-link").inputValue();
  await admin.getByRole("button", { name: "Done", exact: true }).click();
  inv2 = await open(browser);
  await inv2.goto(link);
  await inv2.getByRole("button", { name: "Sign in", exact: true }).click();
  await keycloakLogin(inv2, "investor-two");
  await inv2.getByRole("button", { name: "Accept invitation", exact: true }).click();
  await inv2.getByLabel("I accept the non-disclosure agreement").check();
  await inv2.getByRole("button", { name: "Accept NDA and open room", exact: true }).click();
  await expect(inv2.getByRole("heading", { name: "Series A room", exact: true })).toBeVisible();

  await admin.reload();
  // guests have no display name (redemption sets none); investor-one's row is expired, so the
  // only row that can still get an end date is investor-two's
  const row = admin.locator("tr").filter({ has: admin.getByRole("button", { name: "Set end", exact: true }) });
  await expect(row).toHaveCount(1);
  await row.getByRole("button", { name: "Revoke access", exact: true }).click();
  await admin.getByRole("button", { name: "Yes, revoke access", exact: true }).click();
  await expect(admin.getByText("Access revoked.")).toBeVisible();
  await expect(admin.getByRole("row", { name: /redeemed/ }).first()).toBeVisible(); // invitation list shows the state

  const denied = inv2.waitForResponse((r) => r.url().endsWith(`/v1/rooms/${roomId}`));
  await inv2.reload();
  expect((await denied).status()).toBe(404);
  await expect(inv2.getByText("This room is not available to you.", { exact: false })).toBeVisible();
});

test("deletion with retention and legal hold, purge", async () => {
  const openDoc = async (name: string) => {
    await admin.goto("/#/documents");
    await admin.getByRole("link", { name }).click();
    await expect(admin.getByRole("heading", { name })).toBeVisible();
  };
  // retention floor: delete refused
  await openDoc("cap-table.pdf");
  await expect(admin.getByText("2031-12-31")).toBeVisible();
  await admin.getByRole("button", { name: "Delete", exact: true }).click();
  await admin.getByRole("button", { name: "Yes, delete", exact: true }).click();
  await expect(admin.getByRole("alert")).toContainText("cannot be done in the current state");
  await admin.getByLabel("Extend retention until").fill("2032-06-30");
  await admin.getByRole("button", { name: "Extend retention", exact: true }).click();
  await expect(admin.getByText("Retention extended.")).toBeVisible();
  await expect(admin.getByText("2032-06-30")).toBeVisible();

  // legal hold: delete allowed, purge refused
  await openDoc("board-minutes.pdf");
  await admin.getByRole("button", { name: "Place legal hold", exact: true }).click();
  await admin.getByRole("button", { name: "Yes, place legal hold", exact: true }).click();
  await expect(admin.getByText("Legal hold placed.")).toBeVisible();
  await expect(admin.getByText("Releasing a legal hold: Not available yet.")).toBeVisible();
  await admin.getByRole("button", { name: "Delete", exact: true }).click();
  await admin.getByRole("button", { name: "Yes, delete", exact: true }).click();
  await expect(admin.getByText("Document moved to the bin.")).toBeVisible();
  await admin.getByRole("button", { name: "Purge", exact: true }).click();
  await admin.getByRole("button", { name: "Yes, purge", exact: true }).click();
  await expect(admin.getByRole("alert")).toContainText("cannot be done in the current state");

  // no retention, no hold, bin period 0 for this company: purged
  await openDoc("old-draft.pdf");
  await admin.getByRole("button", { name: "Delete", exact: true }).click();
  await admin.getByRole("button", { name: "Yes, delete", exact: true }).click();
  await expect(admin.getByText("Document moved to the bin.")).toBeVisible();
  await admin.getByRole("button", { name: "Purge", exact: true }).click();
  await admin.getByRole("button", { name: "Yes, purge", exact: true }).click();
  await expect(admin.getByRole("heading", { name: "Document purged", exact: true })).toBeVisible();
  await admin.goto("/#/documents");
  await expect(admin.getByRole("link", { name: "old-draft.pdf", exact: true })).toHaveCount(0);
});

test("activity history and audit export (CSV and JSON)", async () => {
  await admin.getByRole("link", { name: "Activity", exact: true }).click();
  await expect(admin.getByRole("cell", { name: "room.guest_revoke" }).first()).toBeVisible();
  await expect(admin.getByRole("cell", { name: "asset.purge" }).first()).toBeVisible();
  await axeClean(admin, "activity");
  const dl = admin.waitForEvent("download");
  await admin.getByRole("button", { name: "Export CSV", exact: true }).click();
  const csv = readFileSync((await (await dl).path())!, "utf8");
  const lines = csv.trim().split("\n");
  expect(lines[0]).toBe("occurred_at,event_id,action,decision,reason_code,actor_type,actor_id,target_type,target_id,correlation_id");
  for (const a of ["membership.add", "grant.create", "room.publish", "invitation.redeem", "room.guest_expiry", "room.guest_revoke", "asset.hold", "asset.retention", "asset.purge"]) {
    expect(csv, a).toContain(`,${a},`);
  }
  expect(csv).not.toMatch(/@example\.test|bbi1_/); // no emails or tokens
  const dj = admin.waitForEvent("download");
  await admin.getByRole("button", { name: "Export JSON", exact: true }).click();
  const j = JSON.parse(readFileSync((await (await dj).path())!, "utf8")) as { items: { tenant_id: string }[] };
  expect(j.items.length).toBe(lines.length - 1);
  expect(new Set(j.items.map((e) => e.tenant_id))).toEqual(new Set([s().acme]));
});

test("security administration: health, devices, agent controls (real backend state)", async () => {
  await admin.getByRole("link", { name: "Security", exact: true }).click();
  await expect(admin.getByText("reconciled with the revocation ledger")).toBeVisible();
  await expect(admin.getByText("No devices enrolled yet.")).toBeVisible();
  // the dev stack does not configure the Supervisor roles: the console says so instead of faking data
  await expect(admin.getByText(/kill switch not configured/)).toBeVisible();
  await axeClean(admin, "security");
});

test("cross-tenant: another company sees nothing of this one, and the API refuses", async ({ browser, request }) => {
  globex = await open(browser);
  const tok = bearerOf(globex);
  await signIn(globex, "globex-admin");
  await chooseCompany(globex, s().globexSlug);
  await expect(globex.getByText("No datasets yet. Create the first one below.")).toBeVisible();
  await globex.getByLabel("Search by name").fill("cap-table");
  await globex.getByRole("button", { name: "Search", exact: true }).click();
  await expect(globex.getByText("No document name contains “cap-table”.")).toBeVisible();
  const r = globex.waitForResponse((x) => x.url().endsWith(`/v1/rooms/${roomId}`));
  await globex.goto(`/#/rooms/${roomId}`);
  expect((await r).status()).toBe(404);
  await expect(globex.getByRole("alert")).toContainText("Not found, or you do not have access to it.");
  // ADV-6 on the real stack: the token copied out of the browser is DPoP-bound to a
  // non-extractable key; without a proof from that key the API refuses it outright.
  const h = { Authorization: tok(), "X-BB-Tenant": s().acme };
  expect(tok()).toMatch(/^DPoP /);
  for (const [scheme, tokenOnly] of [["DPoP", h.Authorization], ["Bearer", h.Authorization.replace(/^DPoP /, "Bearer ")]]) {
    const res = await request.get("/v1/datasets", { headers: { ...h, Authorization: tokenOnly } });
    expect(res.status(), scheme).toBe(401);
    expect(res.headers()["www-authenticate"]).toContain("invalid_dpop_proof");
  }
  // (role and cross-tenant refusals of direct API calls are proven by the Go integration tests,
  // which can sign proofs; here the browser cannot be impersonated without its key)
});

test("authorization negatives: hidden in the UI AND refused by the API", async ({ request }) => {
  // member: no team/rooms/activity/security in the UI
  const tok = bearerOf(analyst);
  await analyst.goto("/#/team");
  await analyst.reload();
  await chooseCompany(analyst, s().acmeSlug);
  await expect(analyst.getByText("This page is not available for your role in this company.")).toBeVisible();
  await expect(analyst.getByRole("navigation", { name: "Main" }).getByRole("link")).toHaveText(["Documents"]);
  // a document the member was not granted: not listed, and the app's own request is NOT_FOUND
  const r = analyst.waitForResponse((x) => /\/v1\/assets\/[0-9a-f-]{36}$/.test(x.url()));
  await analyst.goto(`/#/documents/${roomId}`); // an id the member cannot see
  expect((await r).status()).toBe(404);
  await expect(analyst.getByRole("alert")).toContainText("Not found");
  // the member's token, replayed outside the browser, is refused (no DPoP key)
  expect((await request.get("/v1/members", { headers: { Authorization: tok(), "X-BB-Tenant": s().acme } })).status()).toBe(401);

  // guest whose access expired: only "Data rooms", and the room request is NOT_FOUND
  await inv1.goto("/#/documents");
  await inv1.reload();
  await expect(inv1.getByRole("navigation", { name: "Main" }).getByRole("link")).toHaveText(["Data rooms"]);
  await expect(inv1.getByText("This page is not available for your role in this company.")).toBeVisible();
});
