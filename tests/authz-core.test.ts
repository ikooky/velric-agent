import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { mockServer, runCommand, tmpOut, rmOut, closeAllServers, respond, type MockServer } from "./helpers.js";

// role-matrix: locks the three phpIPAM lessons + expectation reconciliation.
describe("role-matrix", () => {
  let srv: MockServer; let recon: string;
  const rows = (n: number): string => `<html><body><nav>${"menu item link ".repeat(200)}</nav><table>${"<tr><td>host</td><td>ip</td></tr>".repeat(n)}</table></body></html>`;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /admin/users": (h, res) => { if (h.headers.cookie === "role=admin") res.writeHead(200).end(rows(30)); else if (h.headers.cookie === "role=user") res.writeHead(200).end(rows(30)); else res.writeHead(302, { location: "/login" }).end(); },
      "GET /admin/settings": (h, res) => { if (h.headers.cookie === "role=admin") res.writeHead(200).end(rows(30)); else if (h.headers.cookie === "role=user") res.writeHead(200).end(rows(0)); /* phpIPAM shell: 200 but zero data rows */ else res.writeHead(403).end("denied"); },
      "GET /admin/audit": (h, res) => { if (h.headers.cookie === "role=admin") res.writeHead(200).end(rows(30)); else if (h.headers.cookie === "role=user") res.writeHead(200).end('{"error":"access denied"}'); else res.writeHead(403).end("denied"); },
      "GET /public": (_h, res) => res.writeHead(200).end(rows(30)),
    });
    recon = await tmpOut("rm-");
    await writeFile(join(recon, "gates_report.json"), JSON.stringify({ contentGate: { permissionApiPaths: ["/admin/users", "/admin/settings", "/admin/audit", "/public"] } }));
    await writeFile(join(recon, "site_map.json"), JSON.stringify({ baseUrl: srv.url }));
  });
  afterAll(async () => { await rmOut(recon); await srv.close(); });

  it("302→/login for a role is DENIED, never allowed", async () => {
    const out = await tmpOut("rm-o-");
    const r = await runCommand("role-matrix", [recon, out], { roles: JSON.stringify({ admin: "role=admin", user: "role=user", anon: "x=1" }) });
    await rmOut(out);
    // exit 0: the matrix still carries an escalation (user, a rank-0 role, is allowed on /admin/users while anon is credibly denied).
    expect(r.code).toBe(0);
    const cells = (r.json as { matrix: { role: string; endpoint: string; access: string }[] }).matrix;
    expect(cells.find((c) => c.role === "anon" && c.endpoint.endsWith("/admin/users"))?.access).toBe("denied");
  });

  it("200 with 'access denied' JSON body is AMBIGUOUS, not allowed", async () => {
    const out = await tmpOut("rm-o-");
    const r = await runCommand("role-matrix", [recon, out], { roles: JSON.stringify({ admin: "role=admin", user: "role=user" }) });
    await rmOut(out);
    const cells = (r.json as { matrix: { role: string; endpoint: string; access: string }[] }).matrix;
    expect(cells.find((c) => c.role === "user" && c.endpoint.endsWith("/admin/audit"))?.access).toBe("ambiguous");
  });

  it("200 HTML listing page with zero data rows (phpIPAM shell) is AMBIGUOUS", async () => {
    const out = await tmpOut("rm-o-");
    const r = await runCommand("role-matrix", [recon, out], { roles: JSON.stringify({ admin: "role=admin", user: "role=user" }) });
    await rmOut(out);
    const cells = (r.json as { matrix: { role: string; endpoint: string; access: string }[] }).matrix;
    expect(cells.find((c) => c.role === "user" && c.endpoint.endsWith("/admin/settings"))?.access).toBe("ambiguous");
  });

  it("a role that is allowed nowhere does not count as a credible denial (expired cookie)", async () => {
    const out = await tmpOut("rm-o-");
    const r = await runCommand("role-matrix", [recon, out], { roles: JSON.stringify({ admin: "role=admin", dead: "expired=1" }) });
    await rmOut(out);
    const esc = (r.json as { escalations: unknown[] }).escalations;
    expect(esc).toEqual([]);
  });

  it("expectations: low-priv allow where DENY was declared = violation; expected deny that holds = coverage", async () => {
    const out = await tmpOut("rm-o-");
    const r = await runCommand("role-matrix", [recon, out], { roles: JSON.stringify({ admin: "role=admin", user: "role=user" }), expectations: JSON.stringify({ user: ["deny:/admin/*", "allow:/public"], admin: ["allow:/admin/*"] }) });
    await rmOut(out);
    const v = (r.json as { violations: { endpoint: string; role: string }[] }).violations;
    expect(v.some((x) => x.role === "user" && x.endpoint.endsWith("/admin/users"))).toBe(true);
    expect(v.some((x) => x.role === "user" && x.endpoint.endsWith("/public"))).toBe(false);
  });

  it("usage error without roles → exit 2", async () => {
    const r = await runCommand("role-matrix", [recon, "/tmp/x"], {});
    expect(r.code).toBe(2);
  });
});

// auth-probe: anonymous vs authenticated access mapping.
describe("auth-probe", () => {
  let srv: MockServer; let list = ""; let out = "";
  beforeAll(async () => {
    srv = await mockServer({
      "GET /api/open": (_h, res) => res.writeHead(200).end('{"open":1}'),
      "GET /api/me": (h, res) => { if (h.headers.cookie === "sid=ok") res.writeHead(200).end('{"me":"u"}'); else res.writeHead(401).end('{"error":"unauthenticated"}'); },
      "GET /api/hidden": (h, res) => { if (h.headers.cookie === "sid=ok") res.writeHead(200).end('{"secret":1}'); else res.writeHead(200).end('{"error":"please login"}'); },
    });
    list = join(await tmpOut("ap-"), "endpoints.txt");
    await writeFile(list, [`GET ${srv.url}/api/open`, `${srv.url}/api/me`, `${srv.url}/api/hidden`, `https://cdn.third-party.example/track`].join("\n"));
    out = await tmpOut("ap-o-");
  });
  afterAll(async () => { await rmOut(list.replace(/\/[^/]*$/, "")); await rmOut(out); await srv.close(); });

  it("maps anonymous vs authenticated per endpoint; third-party hosts are dropped", async () => {
    const r = await runCommand("auth-probe", [list, out], { cookie: "sid=ok" });
    expect(r.code).toBe(0);
    const j = r.json as { anonymous: { url: string }[]; authRequired: { url: string }[]; ambiguous: { url: string }[] };
    const all = [...j.anonymous, ...j.authRequired, ...j.ambiguous].map((e) => e.url);
    expect(all.some((u) => u.includes("third-party"))).toBe(false);
    expect(j.anonymous.map((e) => e.url)).toContain(`${srv.url}/api/open`);
    expect(j.authRequired.map((e) => e.url)).toContain(`${srv.url}/api/me`);
  });

  it("200 whose body says 'please login' is not anonymous access", async () => {
    const r = await runCommand("auth-probe", [list, out], { cookie: "sid=ok" });
    const j = r.json as { anonymous: { url: string }[] };
    expect(j.anonymous.map((e) => e.url)).not.toContain(`${srv.url}/api/hidden`);
  });
});

describe("waf-adapt (current behaviour, to be replaced)", () => {
  afterAll(closeAllServers);
  it("reports raw delivery when no WAF signature", async () => {
    const srv = await mockServer({ "GET /": respond(200, "ok page") });
    const out = await tmpOut("wa-");
    const r = await runCommand("waf-adapt", [`${srv.url}/`, "payload", out], { param: "q" });
    await rmOut(out);
    expect(r.code).toBe(0);
    expect((r.json as { deliveredBy: string | null }).deliveredBy).toBe("raw");
    await srv.close();
  });
});
