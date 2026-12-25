import { describe, it, expect, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer, type RouteHandler } from "./helpers.js";

// sqli-probe: error / boolean / time-blind oracles stay module-local; login walls,
// soft-404, WAF pages and denials are decided by core/verdict. Output shape frozen.
const page = (inner: string): string => `<html><head><title>Search results</title></head><body><nav>${"Home Products About Contact Support ".repeat(6)}</nav>${inner}<footer>© Acme Corp. All rights reserved. Address: 12 Harbour Road, Floor 3.</footer></body></html>`;
const listing = (n: number): string => page(`<h1>Search results</h1><p>${n} item(s) matched your query. Refine the search below or browse the catalogue.</p><ul>${Array.from({ length: n }, (_, i) => `<li>Item ${i + 1}: widget variant ${i + 1}, in stock, ships in 2 days</li>`).join("")}</ul>`);
const LOGIN = page(`<h1>Sign in</h1><p>Please enter your credentials to continue.</p><form><input name="username"><input name="password" type="password"></form>`);
const NOT_FOUND = page(`<h1>Not found</h1><p>The page you requested does not exist. Please check the address and try again.</p>`);
const SQL_ERR = page(`<h1>Results</h1><pre>You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version for the right syntax to use near ''' at line 1</pre>`);

const started: MockServer[] = [];
const server = async (routes: Record<string, RouteHandler>): Promise<MockServer> => { const s = await mockServer(routes); started.push(s); return s; };
afterAll(async () => { for (const s of started.splice(0)) await s.close(); });

type Out = { probed: number; confirmed: number; leads: number; detail: { technique: string; payload: string; evidence: string }[] };

describe("sqli-probe", () => {
  it("error-signature on a 500 and boolean divergence → confirmed; exit 0", async () => {
    const srv = await server({
      "GET /search": (h, res) => {
        const q = new URLSearchParams(h.query).get("q") ?? "";
        if (q.includes("'")) { res.writeHead(500, { "content-type": "text/html" }).end(SQL_ERR); return; }          // quote → DB error (hit, even though 5xx)
        if (/AND 1=1$/.test(q)) { res.writeHead(200, { "content-type": "text/html" }).end(listing(5)); return; }   // TRUE branch
        if (/AND 1=2$/.test(q)) { res.writeHead(200, { "content-type": "text/html" }).end(listing(0)); return; }  // FALSE branch
        if (/SLEEP|pg_sleep|WAITFOR|sqlite_sleep/.test(q)) { setTimeout(() => { res.writeHead(200).end(listing(5)); }, 60); return; } // no real delay
        res.writeHead(200, { "content-type": "text/html" }).end(listing(5));
      },
    });
    const out = await tmpOut("sqli-");
    const r = await runCommand("sqli-probe", [`${srv.url}/search?q=1`, out], { param: "q" });
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as Out;
    expect(j.confirmed).toBeGreaterThanOrEqual(2);                                            // boolean-blind + at least one error-oracle confirmation
    const techniques = new Set(j.detail.map((d) => d.technique));
    expect(techniques.has("boolean-blind")).toBe(true);
    expect(techniques.has("error-oracle")).toBe(true);
    expect(j.detail.some((d) => d.technique === "time-blind")).toBe(false);                   // 60ms is not a time-blind hit
    expect(j.probed).toBe(16);                                                                // 1 baseline + 5 quotes + 3×2 boolean + 4 time (no --auth-bypass)
  });

  it("login-redirect on every payload → no confirmed, exit 1", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(302, { location: "/login?next=%2Fsearch" }).end("") });
    const out = await tmpOut("sqli2-");
    const r = await runCommand("sqli-probe", [`${srv.url}/search?q=1`, out], { param: "q" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as Out).confirmed).toBe(0);
  });

  it("login page served with 200 on every payload → no confirmed, exit 1", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(LOGIN) });
    const out = await tmpOut("sqli3-");
    const r = await runCommand("sqli-probe", [`${srv.url}/search?q=1`, out], { param: "q" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.confirmed).toBe(0);
    expect(j.leads).toBe(0);
  });

  it("WAF block on the payload (403 block page) with a slow response → not a time-blind hit", async () => {
    const srv = await server({
      "GET /search": (h, res) => {
        const q = new URLSearchParams(h.query).get("q") ?? "";
        // The WAF inspects only the sleep payloads (quote/boolean grammar is not in its rules) and answers them late.
        if (/SLEEP|pg_sleep|WAITFOR|sqlite_sleep/.test(q)) {
          setTimeout(() => { res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Attention Required! | Cloudflare</h1><p>The request was blocked by a security rule. cf-ray: 7abc123</p></body></html>"); }, 2900);
          return;
        }
        res.writeHead(200, { "content-type": "text/html" }).end(listing(5));
      },
    });
    const out = await tmpOut("sqli4-");
    const r = await runCommand("sqli-probe", [`${srv.url}/search?q=1`, out], { param: "q" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.confirmed).toBe(0);
    // The late WAF page is surfaced as a lead naming the WAF, never as a confirmed time-blind hit.
    const tb = j.detail.filter((d) => d.technique === "time-blind");
    expect(tb.length).toBeGreaterThan(0);
    expect(tb.every((d) => /waf-blocked/.test(d.evidence))).toBe(true);
  }, 20_000);

  it("time-blind: ≥2800ms on the sleep payload vs a fast baseline, real content → confirmed", async () => {
    const srv = await server({
      "GET /search": (h, res) => {
        const q = new URLSearchParams(h.query).get("q") ?? "";
        if (/SLEEP\(3\)/.test(q)) { setTimeout(() => { res.writeHead(200, { "content-type": "text/html" }).end(listing(5)); }, 2900); return; }
        res.writeHead(200, { "content-type": "text/html" }).end(listing(5));
      },
    });
    const out = await tmpOut("sqli5-");
    const r = await runCommand("sqli-probe", [`${srv.url}/search?q=1`, out], { param: "q" });
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as Out;
    expect(j.confirmed).toBe(1);
    expect(j.detail[0]!.technique).toBe("time-blind");
  }, 20_000);

  it("auth-bypass: a 2xx that is merely the login page re-rendered is not a bypass", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(LOGIN + `<!-- ${Math.random()} -->`) });
    const out = await tmpOut("sqli6-");
    const r = await runCommand("sqli-probe", [`${srv.url}/login?u=x`, out], { param: "u", "auth-bypass": true });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as Out).confirmed).toBe(0);
  });

  it("usage: missing args → exit 2", async () => {
    const r = await runCommand("sqli-probe", [], {});
    expect(r.code).toBe(2);
  });
});
