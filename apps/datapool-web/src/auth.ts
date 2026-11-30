// OIDC Authorization Code + PKCE (RFC 7636, S256) against the dev Keycloak.
//
// Tokens live ONLY in this module's memory: never in localStorage,
// sessionStorage, cookies or the DOM. A page reload therefore loses them; the
// app then re-authenticates silently with a top-level redirect (prompt=none)
// that the IdP's own SSO session answers without user interaction.
// sessionStorage holds only the transient redirect state (PKCE verifier,
// state, nonce, where to return) between leaving for the IdP and coming back,
// and is cleared on return. The refresh token (also memory-only) renews the
// access token before it expires.

export type WebConfig = { issuer: string; client_id: string };

type Tokens = { access: string; refresh?: string; idToken?: string; expiresAt: number; dpop: boolean };

const PENDING = "bb.oidc.pending";
const SIGNED_IN = "bb.oidc.signed_in"; // a flag ("1"), never a token: lets a reload try silent re-auth

let tokens: Tokens | null = null;
let cfg: WebConfig | null = null;
let refreshTimer: ReturnType<typeof setTimeout> | undefined;

// DPoP (RFC 9449): one ECDSA P-256 key per page load, generated NON-extractable
// by WebCrypto and held only in memory. Tokens are bound to it (cnf.jkt), so a
// copied access token is useless elsewhere; a reload makes a new key and
// silently signs in again. Limit: script running in this page (XSS) can still
// ask the key to sign while the page is open; the key itself cannot be read out. Signing uses WebCrypto (raw r||s = the JOSE ES256 form).
let dpopKey: Promise<CryptoKeyPair> | null = null;
function keyPair(): Promise<CryptoKeyPair> {
  dpopKey ??= crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]) as Promise<CryptoKeyPair>;
  return dpopKey;
}

const b64json = (v: unknown) => b64url(enc.encode(JSON.stringify(v)));

export async function dpopProof(method: string, url: string, accessToken?: string): Promise<string> {
  const kp = await keyPair();
  const pub = (await crypto.subtle.exportKey("jwk", kp.publicKey)) as JsonWebKey;
  const u = new URL(url, window.location.origin);
  const payload: Record<string, unknown> = { jti: randomString(16), htm: method, htu: u.origin + u.pathname, iat: Math.floor(Date.now() / 1000) };
  if (accessToken) payload.ath = b64url(new Uint8Array(await crypto.subtle.digest("SHA-256", enc.encode(accessToken))));
  const input = b64json({ typ: "dpop+jwt", alg: "ES256", jwk: { kty: pub.kty, crv: pub.crv, x: pub.x, y: pub.y } }) + "." + b64json(payload);
  const sig = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, kp.privateKey, enc.encode(input));
  return input + "." + b64url(new Uint8Array(sig));
}

// authHeaders: the Authorization (and DPoP proof) headers for one API request.
export async function authHeaders(method: string, url: string): Promise<Record<string, string>> {
  const t = tokens && tokens.expiresAt > Date.now() ? tokens : null;
  if (!t) return {};
  if (!t.dpop) return { Authorization: `Bearer ${t.access}` };
  return { Authorization: `DPoP ${t.access}`, DPoP: await dpopProof(method, url, t.access) };
}

const enc = new TextEncoder();

function b64url(bytes: Uint8Array): string {
  let s = "";
  bytes.forEach((b) => (s += String.fromCharCode(b)));
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function randomString(bytes = 32): string {
  const b = new Uint8Array(bytes);
  crypto.getRandomValues(b);
  return b64url(b);
}

export async function pkceChallenge(verifier: string): Promise<string> {
  const d = await crypto.subtle.digest("SHA-256", enc.encode(verifier));
  return b64url(new Uint8Array(d));
}

function endpoint(kind: "auth" | "token" | "logout"): string {
  if (!cfg) throw new Error("not configured");
  return `${cfg.issuer}/protocol/openid-connect/${kind}`;
}

function redirectUri(): string {
  return window.location.origin + "/";
}

export function configure(c: WebConfig) {
  cfg = c;
}

export async function loadConfig(): Promise<WebConfig> {
  const r = await fetch("/web-config.json", { cache: "no-store" });
  if (!r.ok) throw new Error("configuration unavailable");
  const c = (await r.json()) as WebConfig;
  configure(c);
  return c;
}

export type LoginOptions = { silent?: boolean; stepUp?: boolean; returnTo?: string };

// login leaves the page for the IdP. stepUp forces a fresh authentication
// (prompt=login, max_age=0) so auth_time is new and MFA runs again.
export async function login(opts: LoginOptions = {}): Promise<void> {
  const verifier = randomString(48);
  const state = randomString();
  const nonce = randomString();
  sessionStorage.setItem(PENDING, JSON.stringify({ verifier, state, nonce, returnTo: opts.returnTo ?? window.location.hash, silent: !!opts.silent }));
  const p = new URLSearchParams({
    client_id: cfg!.client_id,
    response_type: "code",
    redirect_uri: redirectUri(),
    scope: "openid email profile",
    state,
    nonce,
    code_challenge: await pkceChallenge(verifier),
    code_challenge_method: "S256",
  });
  if (opts.silent) p.set("prompt", "none");
  if (opts.stepUp) {
    p.set("prompt", "login");
    p.set("max_age", "0");
  }
  window.location.assign(`${endpoint("auth")}?${p}`);
}

export type CallbackResult = { handled: false } | { handled: true; ok: boolean; returnTo: string; error?: string };

// handleCallback completes a redirect back from the IdP (code or error in the
// query string). It always removes the query from the address bar.
export async function handleCallback(): Promise<CallbackResult> {
  const q = new URLSearchParams(window.location.search);
  if (!q.has("code") && !q.has("error")) return { handled: false };
  const raw = sessionStorage.getItem(PENDING);
  sessionStorage.removeItem(PENDING);
  const pending = raw ? (JSON.parse(raw) as { verifier: string; state: string; returnTo: string; silent: boolean }) : null;
  const returnTo = pending?.returnTo || "#/";
  window.history.replaceState(null, "", "/" + returnTo);
  if (!pending || q.get("state") !== pending.state) {
    return { handled: true, ok: false, returnTo, error: "The sign-in response did not match this browser session. Please sign in again." };
  }
  if (q.has("error")) {
    const e = q.get("error");
    if (pending.silent) sessionStorage.removeItem(SIGNED_IN);
    return { handled: true, ok: false, returnTo, error: e === "login_required" ? undefined : "Sign-in was not completed." };
  }
  const ok = await tokenRequest({ grant_type: "authorization_code", code: q.get("code")!, code_verifier: pending.verifier, redirect_uri: redirectUri() });
  if (ok) sessionStorage.setItem(SIGNED_IN, "1");
  return { handled: true, ok, returnTo, error: ok ? undefined : "Sign-in failed. Please try again." };
}

async function tokenRequest(params: Record<string, string>): Promise<boolean> {
  const body = new URLSearchParams({ client_id: cfg!.client_id, ...params });
  let r: Response;
  try {
    r = await fetch(endpoint("token"), {
      method: "POST",
      headers: { "Content-Type": "application/x-www-form-urlencoded", DPoP: await dpopProof("POST", endpoint("token")) },
      body,
      credentials: "omit",
    });
  } catch {
    return false;
  }
  if (!r.ok) return false;
  const t = (await r.json()) as { access_token: string; token_type?: string; refresh_token?: string; id_token?: string; expires_in: number };
  tokens = {
    access: t.access_token,
    refresh: t.refresh_token,
    idToken: t.id_token ?? tokens?.idToken,
    expiresAt: Date.now() + t.expires_in * 1000,
    dpop: (t.token_type ?? "").toLowerCase() === "dpop",
  };
  scheduleRefresh();
  return true;
}

function scheduleRefresh() {
  clearTimeout(refreshTimer);
  if (!tokens?.refresh) return;
  const ms = Math.max(5_000, tokens.expiresAt - Date.now() - 30_000);
  refreshTimer = setTimeout(() => void refresh(), ms);
}

export async function refresh(): Promise<boolean> {
  if (!tokens?.refresh) return false;
  const ok = await tokenRequest({ grant_type: "refresh_token", refresh_token: tokens.refresh });
  if (!ok) tokens = null;
  return ok;
}

export function accessToken(): string | null {
  return tokens && tokens.expiresAt > Date.now() ? tokens.access : null;
}

export function wasSignedIn(): boolean {
  return sessionStorage.getItem(SIGNED_IN) === "1";
}

// The id_token is NOT verified here (no signature, iss, aud or nonce check); it
// is kept only as the logout hint and never used for decisions. The nonce sent
// with the request is therefore not a protection this app relies on.
// claims decodes the access token payload for DISPLAY only (email, name).
// Nothing here is trusted: the API verifies every token itself.
export function claims(): { email?: string; name?: string; preferred_username?: string } {
  const t = tokens?.access;
  if (!t) return {};
  try {
    const p = t.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    return JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(p), (c) => c.charCodeAt(0))));
  } catch {
    return {};
  }
}

export function logout() {
  const idToken = tokens?.idToken;
  tokens = null;
  clearTimeout(refreshTimer);
  sessionStorage.removeItem(SIGNED_IN);
  const p = new URLSearchParams({ client_id: cfg!.client_id, post_logout_redirect_uri: redirectUri() });
  if (idToken) p.set("id_token_hint", idToken);
  window.location.assign(`${endpoint("logout")}?${p}`);
}

// test hook
export function _setTokensForTest(access: string | null) {
  tokens = access ? { access, expiresAt: Date.now() + 300_000, dpop: false } : null;
}
