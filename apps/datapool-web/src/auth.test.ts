import { beforeEach, describe, expect, it, vi } from "vitest";
import { _setTokensForTest, accessToken, configure, handleCallback, login, pkceChallenge, randomString } from "./auth";

describe("PKCE and the sign-in redirect", () => {
  beforeEach(() => {
    configure({ issuer: "http://idp.test/realms/r", client_id: "bb-portal" });
    _setTokensForTest(null);
    window.history.replaceState(null, "", "/");
  });

  it("derives the S256 challenge of RFC 7636 appendix B", async () => {
    expect(await pkceChallenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk")).toBe("E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM");
    expect(randomString(48)).toMatch(/^[A-Za-z0-9_-]{64}$/);
  });

  it("sends a code + S256 request and keeps only transient state in sessionStorage", async () => {
    const assign = vi.fn();
    vi.spyOn(window, "location", "get").mockReturnValue({ ...window.location, assign, origin: "http://app.test", hash: "#/rooms" } as Location);
    await login();
    const u = new URL(assign.mock.calls[0][0]);
    expect(u.origin + u.pathname).toBe("http://idp.test/realms/r/protocol/openid-connect/auth");
    expect(u.searchParams.get("response_type")).toBe("code");
    expect(u.searchParams.get("code_challenge_method")).toBe("S256");
    expect(u.searchParams.get("redirect_uri")).toBe("http://app.test/");
    const pending = JSON.parse(sessionStorage.getItem("bb.oidc.pending")!);
    expect(await pkceChallenge(pending.verifier)).toBe(u.searchParams.get("code_challenge"));
    expect(pending.state).toBe(u.searchParams.get("state"));
    vi.restoreAllMocks();
  });

  it("refuses a callback whose state does not match, without calling the token endpoint", async () => {
    sessionStorage.setItem("bb.oidc.pending", JSON.stringify({ verifier: "v", state: "expected", returnTo: "#/" }));
    window.history.replaceState(null, "", "/?code=abc&state=forged");
    const f = vi.spyOn(globalThis, "fetch");
    const r = await handleCallback();
    expect(r).toMatchObject({ handled: true, ok: false });
    expect(f).not.toHaveBeenCalled();
    expect(window.location.search).toBe("");
    expect(sessionStorage.getItem("bb.oidc.pending")).toBeNull();
    f.mockRestore();
  });

  it("exchanges the code and keeps the tokens in memory only", async () => {
    sessionStorage.setItem("bb.oidc.pending", JSON.stringify({ verifier: "the-verifier", state: "s1", returnTo: "#/team" }));
    window.history.replaceState(null, "", "/?code=c1&state=s1");
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ access_token: "AT-secret", refresh_token: "RT-secret", id_token: "IT-secret", expires_in: 300 }), { status: 200 }),
    );
    const r = await handleCallback();
    expect(r).toMatchObject({ handled: true, ok: true, returnTo: "#/team" });
    const body = (f.mock.calls[0][1] as RequestInit).body as URLSearchParams;
    expect(body.get("code_verifier")).toBe("the-verifier");
    expect(body.get("grant_type")).toBe("authorization_code");
    expect(accessToken()).toBe("AT-secret");
    const stored = JSON.stringify({ ...sessionStorage }) + JSON.stringify({ ...localStorage }) + document.cookie;
    expect(stored).not.toMatch(/AT-secret|RT-secret|IT-secret/);
    expect(window.location.search).toBe("");
    f.mockRestore();
  });
});
