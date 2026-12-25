import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, respond, type MockServer } from "./helpers.js";

// admin-surface: reachability decided by core/verdict, product-content regexes stay module-local.
const SOFT = "<html><body><h1>Not Found</h1><p>The page you requested does not exist. Please check the address and try again, or return to the home page to browse the available content.</p></body></html>";
const shell = (title: string): string => `<html><head><title>${title}</title><script src="/static/grafana-app.bundle.js"></script></head><body><div id="root"></div><script>window.__BOOT__={}</script></body></html>`;
const LOGIN = (title: string): string => `<html><body><h1>${title}</h1><p>Please log in to continue. Enter your username and password below to access the console.</p><form><input name="user"><input type="password"></form></body></html>`;

describe("admin-surface", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /actuator": respond(200, '{"_links":{"self":{"href":"http://h/actuator"},"health":{"href":"http://h/actuator/health"}}}'),
      "GET /actuator/env": respond(200, '{"propertySources":[{"name":"s","properties":{"spring.datasource.password":{"value":"x"}}}]}'),
      "GET /actuator/health": respond(200, '{"status":"UP"}'),
      "GET /grafana": respond(200, shell("Grafana")),                 // SPA shell that merely references grafana → NOT a finding, not a lead
      "GET /nacos": respond(200, LOGIN("Nacos")),                     // login wall → candidate lead, never a finding
      "GET /manager/html": respond(401, "<html><body>401</body></html>"), // denied → nothing
      "GET /kibana": (_h, res) => res.writeHead(302, { location: "/login" }).end(""),  // login redirect → nothing
      "GET /version": respond(200, '{"version":"1.2.3","buildVersion":"1.2.3"}'),
      "*": respond(200, SOFT),
    });
  });
  afterAll(() => srv.close());

  it("verified product content → found; login redirect/denied → nothing; login wall → candidate; SPA shell → dropped", async () => {
    const out = await tmpOut("as-");
    const r = await runCommand("admin-surface", [srv.url, out], {});
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as { probed: number; found: { url: string; kind: string; evidence: string }[]; candidates: { url: string; reason: string }[] };
    expect(j.probed).toBeGreaterThan(20);
    const kinds = j.found.map((f) => f.kind);
    expect(kinds).toEqual(expect.arrayContaining(["spring-actuator", "actuator-env", "actuator-health", "version-endpoint"]));
    expect(j.found.find((f) => f.kind === "actuator-env")?.evidence).toMatch(/credential-looking keys/);
    const urls = j.found.map((f) => f.url);
    expect(urls.some((u) => u.endsWith("/grafana"))).toBe(false);
    expect(urls.some((u) => u.endsWith("/nacos"))).toBe(false);
    expect(urls.some((u) => u.endsWith("/manager/html"))).toBe(false);
    expect(urls.some((u) => u.endsWith("/kibana"))).toBe(false);
    expect(urls.some((u) => u.endsWith("/console"))).toBe(false);        // soft-404 catch-all
    expect(j.candidates.map((c) => c.url)).toContain(`${srv.url}/nacos`);
    expect(j.candidates.find((c) => c.url.endsWith("/nacos"))?.reason).toBe("product-content-unverified");
  });

  it("hard-404 origin with nothing exposed → no findings, no candidates, exit 1", async () => {
    const s2 = await mockServer({ "*": respond(404, "<html><body><h1>404 Not Found</h1><p>No resource matches the request.</p></body></html>") });
    const out = await tmpOut("as2-");
    const r = await runCommand("admin-surface", [s2.url, out], {});
    await rmOut(out); await s2.close();
    expect(r.code).toBe(1);
    const j = r.json as { found: unknown[]; candidates: unknown[] };
    expect(j.found).toEqual([]);
    expect(j.candidates).toEqual([]);
  });

  it("WAF in front → nothing found, nothing enumerated, exit 1", async () => {
    const s3 = await mockServer({ "*": (_h, res) => res.writeHead(403, { server: "cloudflare" }).end("<title>Attention Required! | Cloudflare</title>") });
    const out = await tmpOut("as3-");
    const r = await runCommand("admin-surface", [s3.url, out], {});
    await rmOut(out); await s3.close();
    expect(r.code).toBe(1);
    expect((r.json as { found: unknown[]; candidates: unknown[] }).found).toEqual([]);
  });

  it("usage → exit 2", async () => {
    expect((await runCommand("admin-surface", [srv.url], {})).code).toBe(2);
  });
});
