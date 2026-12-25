import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { readFile } from "node:fs/promises";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer } from "./helpers.js";

// oauth-bypass: the redirect_uri matrix is module-specific (code/token in the Location,
// host of the 302 target). core/verdict only decides the one generic question: is the 200 a
// real consent/error page, or the IdP's login wall (which merely echoes the redirect_uri)?
// Output shape (OAuthVector.verdict accepted|consent-page|rejected|error) is frozen.
describe("oauth-bypass", () => {
  let srv: MockServer;
  const consent = (uri: string): string => `<html><body><h1>Authorize application</h1><p>An application is requesting access to your account. Review the requested scopes and the redirect address below, then choose Allow or Deny. The application will receive a one-time code at <strong>${uri}</strong> which it can exchange for an access token. Only continue if you recognise this application.</p><button>Allow</button><button>Deny</button></body></html>`;
  const loginWall = (uri: string): string => `<html><body><h1>Sign in</h1><p>Enter your credentials to continue to the application. After signing in you will be asked whether to allow the request. The application provided the return address ${uri}; this is shown for your information only and does not affect where the code is sent until you approve it.</p><form><input name=user><input name=pass></form></body></html>`;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /auth/loose": (h, res) => {
        const ru = new URL(h.query, "http://x").searchParams.get("redirect_uri") ?? "";
        if (ru === "https://app.example.test/callback") { res.writeHead(302, { location: "https://app.example.test/callback?code=abc" }).end(); return; }
        // Vulnerable IdP: any redirect_uri is honoured and the code goes there.
        res.writeHead(302, { location: `${ru.startsWith("//") ? `https:${ru}` : ru}${ru.includes("?") ? "&" : "?"}code=stolen` }).end();
      },
      "GET /auth/strict": (_h, res) => res.writeHead(400, { "content-type": "text/html" }).end("<html><body><h1>Invalid request</h1><p>The redirect_uri is not associated with this client. Go back and use a registered redirect address.</p></body></html>"),
      "GET /auth/consent": (h, res) => {
        const ru = new URL(h.query, "http://x").searchParams.get("redirect_uri") ?? "";
        if (ru === "https://app.example.test/callback") { res.writeHead(302, { location: "https://app.example.test/callback?code=abc" }).end(); return; }
        res.writeHead(200, { "content-type": "text/html" }).end(consent(ru));
      },
      "GET /auth/loginwall": (h, res) => {
        const ru = new URL(h.query, "http://x").searchParams.get("redirect_uri") ?? "";
        if (ru === "https://app.example.test/callback") { res.writeHead(302, { location: "https://app.example.test/callback?code=abc" }).end(); return; }
        res.writeHead(200, { "content-type": "text/html" }).end(loginWall(ru));
      },
      "GET /auth/waf": (h, res) => {
        const ru = new URL(h.query, "http://x").searchParams.get("redirect_uri") ?? "";
        if (ru === "https://app.example.test/callback") { res.writeHead(302, { location: "https://app.example.test/callback?code=abc" }).end(); return; }
        res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<title>Attention Required! | Cloudflare</title>");
      },
    });
  });
  afterAll(() => srv.close());

  type Vector = { name: string; redirectUri: string; status: number; locationHost: string; verdict: string; evidence: string };
  const run = async (path: string): Promise<{ code: number; json: { takeoverRisk: boolean; honest: unknown; accepted: Vector[] }; vectors: Vector[] }> => {
    const out = await tmpOut("oa-");
    const r = await runCommand("oauth-bypass", [`${srv.url}${path}?client_id=c1&redirect_uri={REDIRECT}&state={STATE}`, "https://app.example.test/callback", out], { pkce: false });
    const doc = JSON.parse(await readFile((r.json as { artifacts: { path: string }[] }).artifacts[0]!.path, "utf8")) as { vectors: Vector[] };
    await rmOut(out);
    return { code: r.code, json: r.json as never, vectors: doc.vectors };
  };

  it("IdP 302s the code to an attacker host for a parsing quirk → accepted, takeoverRisk, exit 0", async () => {
    const { code, json, vectors } = await run("/auth/loose");
    expect(code).toBe(0);
    expect(json.takeoverRisk).toBe(true);
    const by = Object.fromEntries(vectors.map((v) => [v.name, v]));
    expect(by["evil-prefix-path"]).toMatchObject({ verdict: "accepted", locationHost: "evil-velric.test" });
    expect(by["evil-prefix-path"]!.evidence).toMatch(/302 → https:\/\/evil-velric\.test/);
    expect(json.accepted.length).toBeGreaterThanOrEqual(2);
  });

  it("strict IdP rejects every quirk → rejected, no takeover, exit 1", async () => {
    const { code, json, vectors } = await run("/auth/strict");
    expect(code).toBe(1);
    expect(json.takeoverRisk).toBe(false);
    expect(vectors.every((v) => v.verdict === "rejected")).toBe(true);
  });

  it("200 consent page embedding the evil URI → consent-page (weaker, one click), NOT takeover", async () => {
    const { code, json, vectors } = await run("/auth/consent");
    expect(json.takeoverRisk).toBe(false);
    expect(code).toBe(1);
    const cp = vectors.filter((v) => v.verdict === "consent-page");
    expect(cp.length).toBeGreaterThan(0);
    expect(cp.every((v) => /one click/.test(v.evidence))).toBe(true);
  });

  it("200 LOGIN WALL that merely echoes the evil redirect_uri → rejected (login wall), not consent-page", async () => {
    const { vectors } = await run("/auth/loginwall");
    expect(vectors.filter((v) => v.verdict === "consent-page")).toEqual([]);
    const rejected = vectors.filter((v) => v.verdict === "rejected");
    expect(rejected.length).toBeGreaterThan(0);
    expect(rejected.every((v) => /login/i.test(v.evidence))).toBe(true);
  });

  it("WAF in front → rejected with the WAF named, no takeover", async () => {
    const { json, vectors } = await run("/auth/waf");
    expect(json.takeoverRisk).toBe(false);
    expect(vectors.filter((v) => v.verdict === "accepted")).toEqual([]);
    expect(vectors.filter((v) => /block page|waf/i.test(v.evidence)).length).toBeGreaterThan(0);
  });

  it("usage → exit 2", async () => {
    const r = await runCommand("oauth-bypass", ["x"], {});
    expect(r.code).toBe(2);
  });
});
