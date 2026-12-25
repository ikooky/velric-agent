import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, respond, type MockServer } from "./helpers.js";

// paths (pathProbe) + dir-fuzz: per-probe verdict through core/verdict. Output shapes frozen.
const SOFT = "<html><body><h1>Not Found</h1><p>The page you requested does not exist. Please check the address and try again, or return to the home page to browse the available content.</p></body></html>";
const real = (seed: string): string => `<html><body><h1>${seed}</h1><nav>${"menu link ".repeat(40)}</nav><table>${"<tr><td>user account row</td><td>active</td></tr>".repeat(20)}</table></body></html>`;

describe("paths (pathProbe)", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /actuator/env": respond(200, '{"propertySources":[{"name":"server","properties":{"spring.datasource.password":{"value":"s3cr3t"}}}]}'),
      "GET /backup.zip": respond(200, "PK\u0003\u0004 backup archive bytes here, not a page at all", { "content-type": "application/octet-stream" }),
      "GET /admin/": (_h, res) => res.writeHead(302, { location: "/login", "content-type": "text/html" }).end(""),          // login redirect → not a finding
      "GET /console/": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(real("Console") + "<p>Please log in to continue</p>"), // login page 200 → not a finding
      "GET /graphql": respond(403, "<html><body>Forbidden</body></html>"),     // denied → not a finding
      "GET /robots.txt": respond(200, "User-agent: *\nDisallow: /private\n", { "content-type": "text/plain" }),
      "*": respond(200, SOFT),                                                   // soft-404 for everything else
    });
  });
  afterAll(() => srv.close());

  it("keeps real content, drops login redirect / login page / denied / soft-404", async () => {
    const out = await tmpOut("pp-");
    const r = await runCommand("paths", [srv.url, out], {});
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as { probed: number; found: { path: string; status: number }[]; soft404: { status: number } | null };
    const paths = j.found.map((f) => f.path);
    expect(j.soft404?.status).toBe(200);
    expect(paths).toContain("/actuator/env");
    expect(paths).toContain("/backup.zip");
    expect(paths).toContain("/robots.txt");
    expect(paths).not.toContain("/admin/");
    expect(paths).not.toContain("/console/");
    expect(paths).not.toContain("/graphql");
    expect(paths).not.toContain("/definitely-not-here");
    expect(j.found.find((f) => f.path === "/actuator/env")?.status).toBe(200);
  });

  it("hard-404 origin: no calibration, 404s skipped, no soft404 recorded", async () => {
    const s2 = await mockServer({ "GET /metrics": respond(200, "# HELP process_cpu_seconds_total\n", { "content-type": "text/plain" }), "*": respond(404, "<html><body><h1>404</h1></body></html>") });
    const out = await tmpOut("pp2-");
    const r = await runCommand("paths", [s2.url, out], {});
    await rmOut(out); await s2.close();
    expect(r.code).toBe(0);
    const j = r.json as { found: { path: string }[]; soft404: { status: number } | null };
    expect(j.soft404?.status).toBe(404);
    expect(j.found.map((f) => f.path)).toEqual(["/metrics"]);
  });

  it("usage → exit 2", async () => {
    const r = await runCommand("paths", [srv.url], {});
    expect(r.code).toBe(2);
  });
});

describe("dir-fuzz (wordlist mode)", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /api": respond(200, '{"status":"ok","version":"v2","routes":["/users","/orders"]}'),
      "GET /login": respond(200, real("Login") + "<form><input type=password></form><p>Please log in to continue</p>"),
      "GET /panel": respond(403, "<html><body><h1>403</h1><p>Access denied</p></body></html>"),
      "*": respond(200, SOFT),
    });
  });
  afterAll(() => srv.close());

  it("reports the real endpoint, filters login page, denied and soft-404; exit 0", async () => {
    const out = await tmpOut("df-");
    const r = await runCommand("dir-fuzz", [out], { url: `${srv.url}/FUZZ`, words: "api,login,panel,zzz" });
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as { probed: number; hits: { url: string; status: number }[]; calibration: { softStatus: number | null } };
    expect(j.calibration.softStatus).toBe(200);
    expect(j.hits.map((h) => new URL(h.url).pathname)).toEqual(["/api"]);
    expect(j.hits[0]!.status).toBe(200);
  });

  it("hard-404 origin: 404 is the calibration and non-404 content is kept", async () => {
    const s2 = await mockServer({ "GET /api": respond(200, '{"status":"ok"}'), "*": respond(404, "<html><body><h1>404</h1><p>not found</p></body></html>") });
    const out = await tmpOut("df2-");
    const r = await runCommand("dir-fuzz", [out], { url: `${s2.url}/FUZZ`, words: "api,zzz" });
    await rmOut(out); await s2.close();
    expect(r.code).toBe(0);
    const j = r.json as { hits: { url: string }[]; calibration: { softStatus: number | null } };
    expect(j.calibration.softStatus).toBe(404);
    expect(j.hits.map((h) => new URL(h.url).pathname)).toEqual(["/api"]);
  });

  it("usage → exit 2", async () => {
    expect((await runCommand("dir-fuzz", [], {})).code).toBe(2);
    expect((await runCommand("dir-fuzz", ["/tmp/x-never"], { preset: "sensitive" })).code).toBe(2);
  });
});
