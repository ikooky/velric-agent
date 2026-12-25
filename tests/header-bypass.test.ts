import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer } from "./helpers.js";

// header-bypass: auth-header differential judged by core/verdict. Verdict enum is frozen:
// bypassed | no-change | softer-error | shell-suspect.
type Attempt = { technique: string; baseline: number; tampered: number; verdict: string };
const attempts = (r: { json: unknown }): Attempt[] => (r.json as { attempts: Attempt[] }).attempts;
const by = (r: { json: unknown }): Record<string, Attempt> => Object.fromEntries(attempts(r).map((a) => [a.technique, a]));

describe("header-bypass", () => {
  let srv: MockServer;
  const rows = (n: number): string => `<html><body><nav>${"settings menu link ".repeat(80)}</nav><table>${"<tr><td>user</td><td>email</td><td>role</td></tr>".repeat(n)}</table></body></html>`;
  const DENIED = "<html><body><h1>403</h1><p>You do not have permission to view this resource. Ask your administrator for access.</p></body></html>";
  const SOFT = "<html><body><h1>Not found</h1><p>The page you requested does not exist. Please check the address and try again, or return to the home page. If you followed a link here, it may be outdated; use the search box above to find what you were looking for, or contact the site administrator if the problem persists.</p></body></html>";
  beforeAll(async () => {
    srv = await mockServer({
      "GET /api/admin": (h, res) => {
        if (h.query.includes("_method=PUT")) return res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Welcome</h1><p>Sign in with your corporate account to continue to the admin console.</p></body></html>"); // query override → login page
        const v = Object.entries(h.headers).find(([k]) => k.startsWith("x-"))?.[1];
        if (h.headers["x-custom-ip-authorization"] === "127.0.0.1") return res.writeHead(200, { "content-type": "text/html" }).end(rows(30)); // real bypass
        if (h.headers["x-forwarded-for"] === "127.0.0.1") return res.writeHead(302, { location: "/login" }).end(); // login wall
        if (h.headers["x-forwarded-for"] === "10.0.0.1") return res.writeHead(200, { "content-type": "text/html" }).end(SOFT); // soft-404 fallback
        if (h.headers["x-original-url"] === "/") return res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Please log in to continue to the admin console.</p></body></html>"); // 200 login page
        if (h.headers["x-rewrite-url"] === "/") return res.writeHead(200, { "content-type": "text/html" }).end('<html><body>{"error":"access denied"}</body></html>'); // deniedish 200
        if (h.headers["x-forwarded-host"] !== undefined) return res.writeHead(200, { "content-type": "text/html" }).end("<html><body><div id=\"root\"></div><script src=\"/app.js\"></script></body></html>"); // SPA shell
        if (h.headers["x-http-method-override"] === "PUT") return res.writeHead(404, { "content-type": "text/html" }).end("<html><body><h1>404</h1><p>no such resource</p></body></html>"); // softer error
        if (h.headers["x-http-method-override"] === "DELETE") return res.writeHead(405, { "content-type": "text/html" }).end("<html><body><h1>405</h1><p>method not allowed for this resource</p></body></html>"); // softer error
        if (h.headers["x-method-override"] === "POST") return res.writeHead(500, { "content-type": "text/html" }).end("<html><body><h1>500</h1><p>unexpected condition</p></body></html>"); // softer error (5xx)
        if (v !== undefined) return res.writeHead(403, { "content-type": "text/html" }).end(DENIED); // unchanged denial
        return res.writeHead(403, { "content-type": "text/html" }).end(DENIED);
      },
      "GET /api/public": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(rows(5)), // not gated: skipped
      // Router fallback for unknown paths (what softBaseline calibrates on): 200 + the "not found" page.
      "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(SOFT),
    });
  });
  afterAll(() => srv.close());

  it("2xx with real content on a gated URL → bypassed; exit 0", async () => {
    const out = await tmpOut("hb-");
    const r = await runCommand("header-bypass", [out], { urls: `${srv.url}/api/admin` });
    await rmOut(out);
    expect(r.code).toBe(0);
    expect(by(r)["custom-ip-authz-localhost"]?.verdict).toBe("bypassed");
    expect(((r.json as { bypasses: unknown[] }).bypasses).length).toBe(1);
  });

  it("3xx → login is no-change (never a bypass)", async () => {
    const out = await tmpOut("hb-");
    const r = await runCommand("header-bypass", [out], { urls: `${srv.url}/api/admin` });
    await rmOut(out);
    expect(by(r)["xff-localhost"]?.verdict).toBe("no-change");
  });

  it("2xx that is the soft-404 fallback page is not a bypass (soft-404 miss → no-change)", async () => {
    const out = await tmpOut("hb-");
    const r = await runCommand("header-bypass", [out], { urls: `${srv.url}/api/admin` });
    await rmOut(out);
    expect(by(r)["xff-internal"]?.verdict).toBe("no-change");
    expect(by(r)["xff-internal"]?.tampered).toBe(200);
  });

  it("2xx login page (different body from the denial) is not a bypass", async () => {
    const out = await tmpOut("hb-");
    const r = await runCommand("header-bypass", [out], { urls: `${srv.url}/api/admin` });
    await rmOut(out);
    expect(by(r)["aspnet-original-url"]?.verdict).toBe("no-change");
    expect(by(r)["method-override-query"]?.verdict).toBe("no-change");
  });

  it("2xx denied-ish body (gateway '200 + error') is not a bypass", async () => {
    const out = await tmpOut("hb-");
    const r = await runCommand("header-bypass", [out], { urls: `${srv.url}/api/admin` });
    await rmOut(out);
    expect(by(r)["aspnet-rewrite-url"]?.verdict).toBe("no-change");
  });

  it("2xx SPA shell is shell-suspect, not bypassed", async () => {
    const out = await tmpOut("hb-");
    const r = await runCommand("header-bypass", [out], { urls: `${srv.url}/api/admin` });
    await rmOut(out);
    expect(by(r)["xfh-pollution"]?.verdict).toBe("shell-suspect");
  });

  it("401/403 → other 4xx/5xx is softer-error (status change kept, with the judge's miss reason as the note)", async () => {
    const out = await tmpOut("hb-");
    const r = await runCommand("header-bypass", [out], { urls: `${srv.url}/api/admin` });
    await rmOut(out);
    expect(by(r)["method-override-put"]?.verdict).toBe("softer-error");
    expect(by(r)["method-override-delete"]?.verdict).toBe("softer-error");
    expect(by(r)["method-override-post"]?.verdict).toBe("softer-error");
    expect(by(r)["method-override-put"]?.note).toBe("error");
  });

  it("same 403 as baseline → no-change; ungated URLs are not probed", async () => {
    const out = await tmpOut("hb-");
    const r = await runCommand("header-bypass", [out], { urls: `${srv.url}/api/admin,${srv.url}/api/public` });
    await rmOut(out);
    expect(by(r)["xff-xorigin-internal"]?.verdict).toBe("no-change");
    expect(attempts(r).every((a) => a.baseline === 403)).toBe(true);
    expect(attempts(r).length).toBe(14);
  });

  it("no bypass anywhere → exit 1", async () => {
    const srv2 = await mockServer({ "*": (_h, res) => res.writeHead(403).end("<h1>403</h1><p>forbidden</p>") });
    const out = await tmpOut("hb2-");
    const r = await runCommand("header-bypass", [out], { urls: `${srv2.url}/x` });
    await rmOut(out); await srv2.close();
    expect(r.code).toBe(1);
  });

  it("usage error without --urls → exit 2", async () => {
    const r = await runCommand("header-bypass", ["/tmp/x"], {});
    expect(r.code).toBe(2);
  });
});
