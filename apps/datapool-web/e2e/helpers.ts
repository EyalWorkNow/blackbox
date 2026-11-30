import AxeBuilder from "@axe-core/playwright";
import { expect, type Page } from "@playwright/test";
import * as OTPAuth from "otpauth";
import { users } from "./env";

export const email = (u: string) => `${u}@example.test`;

const lastCode: Record<string, string> = {};

// totp: RFC 6238 code of a dev user. Keycloak keys the HMAC with the raw
// secret bytes and refuses a code that was already used (no reuse), so wait
// for the next period when the current code was spent.
async function totp(user: string): Promise<string> {
  const secret = users()[`${user.toUpperCase().replace(/-/g, "_")}_OTP_SECRET`];
  if (!secret) throw new Error(`no OTP secret for ${user}`);
  const t = new OTPAuth.TOTP({ secret: OTPAuth.Secret.fromUTF8(secret), digits: 6, period: 30, algorithm: "SHA1" });
  let code = t.generate();
  while (code === lastCode[user]) {
    await new Promise((r) => setTimeout(r, 2000));
    code = t.generate();
  }
  lastCode[user] = code;
  return code;
}

// keycloakLogin fills the IdP's forms (password, then OTP when asked).
export async function keycloakLogin(page: Page, user: string) {
  const pw = users()[`${user.toUpperCase().replace(/-/g, "_")}_PASSWORD`];
  await page.locator("#username").fill(user);
  await page.locator("#password").fill(pw);
  await page.locator("#kc-login").click();
  const otp = page.locator("#otp");
  const app = page.locator("header.top, main#main");
  await expect(otp.or(app).first()).toBeVisible();
  if (await otp.isVisible()) {
    await otp.fill(await totp(user));
    await page.locator("#kc-login").click();
  }
  await expect(page.locator("main#main")).toBeVisible();
}

// signIn opens the app at hash, follows "Sign in" to the IdP and back.
export async function signIn(page: Page, user: string, hash = "#/") {
  await page.goto("/" + hash);
  await page.getByRole("button", { name: "Sign in", exact: true }).click();
  await keycloakLogin(page, user);
}

// chooseCompany selects the run's company when the user has several.
export async function chooseCompany(page: Page, slug: string) {
  const sel = page.locator("#tenant-select");
  const chooser = page.getByRole("button", { name: new RegExp(`^${slug} `) });
  await expect(sel.or(chooser).or(page.locator("header.top .who span")).first()).toBeVisible();
  if (await sel.isVisible()) {
    const value = await sel.locator("option", { hasText: slug }).getAttribute("value");
    await sel.selectOption(value!);
  } else if (await chooser.isVisible()) {
    await chooser.click();
  }
}

export async function axeClean(page: Page, label: string) {
  const r = await new AxeBuilder({ page }).withTags(["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"]).analyze();
  expect(
    r.violations.map((v) => `${label}: ${v.id} ${v.nodes.map((n) => n.target.join(" ")).join(", ")}`),
    `axe violations on ${label}`,
  ).toEqual([]);
}

// bearerOf records the Authorization header the app sends, so a test can ask
// the backend directly whether it refuses what the UI hides.
export function bearerOf(page: Page): () => string {
  let tok = "";
  page.on("request", (r) => {
    const h = r.headers()["authorization"];
    if (h && r.url().includes("/v1/")) tok = h;
  });
  return () => tok;
}

export function localInput(d: Date): string {
  const p = (n: number) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())}T${p(d.getHours())}:${p(d.getMinutes())}:${p(d.getSeconds())}`;
}
