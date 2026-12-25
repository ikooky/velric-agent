import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, respond, type MockServer } from "./helpers.js";

// path-auth-bypass: verdict mapping through core/verdict. Output shape (PathVerdict) is frozen.
describe("path-auth-bypass", () => {
  let srv: MockServer;
  const rows = (n: number): string => `<html><body><nav>${"menu link ".repeat(100)}</nav><table>${"<tr><td>host</td><td>ip</td></tr>".repeat(n)}</table></body></html>`;
  beforeAll(async () => {
    srv = await mockServer({
      // The filter guards /admin exactly; the app behind it answers every other spelling.
      "GET /admin": (_h, res) => res.writeHead(403, { "content-type": "text/html" }).end("<html><body><h1>403</h1><p>forbidden by proxy</p></body></html>"),
      "GET /admin/..;/*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(rows(20)),                    // real bypass → real content
      "GET /admin//": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1></body></html>"), // reaches app but login wall
      "GET /ADMIN": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end("<html><body>The page you requested does not exist.</body></html>"), // soft-404
      "GET /admin%00": (_h, res) => res.writeHead(403, { "content-type": "text/html" }).end("<html><body><h1>403</h1><p>forbidden by proxy</p></body></html>"), // unchanged denial
      "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end("<html><body>The page you requested does not exist.</body></html>"),
    });
  });
  afterAll(() => srv.close());

  it("maps: real content→bypassed, login wall→probably, soft-404→soft-404, same denial→unchanged; exit 0 when bypassed", async () => {
    const out = await tmpOut("pab-");
    const r = await runCommand("path-auth-bypass", [`${srv.url}/admin`, out], {});
    await rmOut(out);
    expect(r.code).toBe(0);
    const by = Object.fromEntries(((r.json as { variants: { name: string; verdict: string }[] }).variants).map((v) => [v.name, v.verdict]));
    expect(by["dotdot-semicolon"]).toBe("bypassed");
    expect(by["double-slash"]).toBe("probably");
    expect(by["upper-case"]).toBe("soft-404");
    expect(by["null-suffix"]).toBe("unchanged");
  });

  it("no bypass → exit 1", async () => {
    const srv2 = await mockServer({ "*": (_h, res) => res.writeHead(403).end("<h1>403</h1>") });
    const out = await tmpOut("pab2-");
    const r = await runCommand("path-auth-bypass", [`${srv2.url}/admin`, out], {});
    await rmOut(out); await srv2.close();
    expect(r.code).toBe(1);
  });

  it("WAF in front → every variant waf-blocked, no bypass", async () => {
    const srv3 = await mockServer({ "*": (_h, res) => res.writeHead(403, { server: "cloudflare" }).end("<title>Attention Required! | Cloudflare</title>") });
    const out = await tmpOut("pab3-");
    const r = await runCommand("path-auth-bypass", [`${srv3.url}/admin`, out], {});
    await rmOut(out); await srv3.close();
    expect(r.code).toBe(1);
    expect(((r.json as { variants: { verdict: string }[] }).variants).every((v) => v.verdict === "blocked" || v.verdict === "unchanged")).toBe(true);
  });
});
