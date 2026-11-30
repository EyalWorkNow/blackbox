import { describe, expect, it, vi } from "vitest";
import { authHeaders, configure, dpopProof, handleCallback } from "./auth";

const dec = (s: string) => JSON.parse(new TextDecoder().decode(Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0))));
const bytes = (s: string) => Uint8Array.from(atob(s.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

describe("DPoP (RFC 9449) in the browser", () => {
  it("signs an ES256 proof with a public-key-only jwk header that verifies, binding method, URL (no query) and ath", async () => {
    const p = await dpopProof("GET", "http://app.test/v1/assets?q=x", "the-token");
    const [h, b, s] = p.split(".");
    const header = dec(h);
    const body = dec(b);
    expect(header).toMatchObject({ typ: "dpop+jwt", alg: "ES256", jwk: { kty: "EC", crv: "P-256" } });
    expect(header.jwk.d).toBeUndefined(); // never the private key
    expect(body).toMatchObject({ htm: "GET", htu: "http://app.test/v1/assets" });
    const ath = new Uint8Array(await crypto.subtle.digest("SHA-256", new TextEncoder().encode("the-token")));
    expect(bytes(body.ath)).toEqual(ath);
    const pub = await crypto.subtle.importKey("jwk", header.jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"]);
    expect(await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, pub, bytes(s), new TextEncoder().encode(h + "." + b))).toBe(true);
    const p2 = await dpopProof("GET", "http://app.test/v1/assets", "the-token");
    expect(dec(p2.split(".")[1]).jti).not.toBe(body.jti); // fresh jti per proof
    expect(dec(p2.split(".")[0]).jwk).toEqual(header.jwk); // same key for the page's lifetime
  });

  it("sends the token-endpoint request with a proof and then uses the DPoP scheme for API calls", async () => {
    configure({ issuer: "http://idp.test/realms/r", client_id: "bb-portal" });
    sessionStorage.setItem("bb.oidc.pending", JSON.stringify({ verifier: "v", state: "s", returnTo: "#/" }));
    window.history.replaceState(null, "", "/?code=c&state=s");
    const f = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ access_token: "AT", token_type: "DPoP", expires_in: 300 }), { status: 200 }),
    );
    expect((await handleCallback()).handled).toBe(true);
    const h = (f.mock.calls[0][1] as RequestInit).headers as Record<string, string>;
    expect(dec(h.DPoP.split(".")[1])).toMatchObject({ htm: "POST", htu: "http://idp.test/realms/r/protocol/openid-connect/token" });
    const api = await authHeaders("POST", "/v1/rooms");
    expect(api.Authorization).toBe("DPoP AT");
    expect(dec(api.DPoP.split(".")[1])).toMatchObject({ htm: "POST", htu: window.location.origin + "/v1/rooms" });
    f.mockRestore();
  });
});
