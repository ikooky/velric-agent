import { describe, it, expect, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer, type RouteHandler } from "./helpers.js";

// nosqli-probe: the $ne row-count divergence and the Mongo error signature stay
// module-local; whether a 2xx is real content (not a login wall / soft-404 / WAF /
// denial) is decided by core/verdict. Output shape frozen.
const page = (inner: string): string => `<html><head><title>Acme</title></head><body><nav>${"Home Products About Contact Support ".repeat(6)}</nav>${inner}<footer>© Acme Corp. All rights reserved. Address: 12 Harbour Road, Floor 3.</footer></body></html>`;
const LOGIN = page(`<h1>Sign in</h1><p>Please enter your credentials to continue.</p><form><input name="username"><input name="password" type="password"></form>`);
const NOT_FOUND = page(`<h1>Not found</h1><p>The page you requested does not exist. Please check the address and try again.</p>`);
const users = (n: number): string => JSON.stringify({ data: Array.from({ length: n }, (_, i) => ({ id: i + 1, name: `user${i + 1}`, email: `user${i + 1}@example.test` })), total: n });

const started: MockServer[] = [];
const server = async (routes: Record<string, RouteHandler>): Promise<MockServer> => { const s = await mockServer(routes); started.push(s); return s; };
afterAll(async () => { for (const s of started.splice(0)) await s.close(); });

type Out = { probed: number; confirmed: number; leads: number; detail: { vector: string; payload: string; evidence: string }[] };

describe("nosqli-probe", () => {
  it("$ne returns many rows vs a 1-row baseline → confirmed operator-$ne; exit 0", async () => {
    const srv = await server({
      "GET /api/users": (h, res) => {
        const id = new URLSearchParams(h.query).get("id") ?? "";
        const ct = { "content-type": "application/json" };
        if (/^\{"\$ne"/.test(id)) { res.writeHead(200, ct).end(users(42)); return; }       // operator evaluated: every row
        if (/\$where|\$regex|\$exists|\$gt/.test(id)) { res.writeHead(200, ct).end(users(1)); return; } // accepted but same semantics
        res.writeHead(200, ct).end(users(1));
      },
    });
    const out = await tmpOut("nosqli-");
    const r = await runCommand("nosqli-probe", [`${srv.url}/api/users?id=7`, out], { param: "id" });
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as Out;
    expect(j.confirmed).toBeGreaterThanOrEqual(1);
    expect(j.detail.filter((d) => d.evidence.includes("CONFIRMED") || /^row/.test(d.evidence)).map((d) => d.vector)).toContain("operator-$ne");
    expect(j.detail.filter((d) => /^row/.test(d.evidence)).every((d) => /operator-\$ne/.test(d.vector))).toBe(true);
    expect(j.probed).toBe(11);                                                              // 1 baseline + 10 vectors
  });

  it("Mongo error signature → lead (never confirmed), exit 1 when nothing else diverges", async () => {
    const srv = await server({
      "GET /api/users": (h, res) => {
        const id = new URLSearchParams(h.query).get("id") ?? "";
        if (/\$where/.test(id)) { res.writeHead(400, { "content-type": "application/json" }).end(JSON.stringify({ error: "MongoServerError: $where is not allowed for this context" })); return; }
        res.writeHead(200, { "content-type": "application/json" }).end(users(1));
      },
    });
    const out = await tmpOut("nosqli2-");
    const r = await runCommand("nosqli-probe", [`${srv.url}/api/users?id=7`, out], { param: "id" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.confirmed).toBe(0);
    expect(j.leads).toBe(1);
    expect(j.detail[0]!.vector).toBe("operator-$where");
  });

  it("login redirect on the API → no confirmed, exit 1", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(302, { location: "/auth/signin" }).end("") });
    const out = await tmpOut("nosqli3-");
    const r = await runCommand("nosqli-probe", [`${srv.url}/api/users?id=7`, out], { param: "id" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as Out).confirmed).toBe(0);
  });

  it("a 200 login page (HTML) counts as no rows — no count divergence", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(LOGIN) });
    const out = await tmpOut("nosqli4-");
    const r = await runCommand("nosqli-probe", [`${srv.url}/api/users?id=7`, out], { param: "id" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.confirmed).toBe(0);
    expect(j.leads).toBe(0);
  });

  it("baseline 404 JSON error object vs 200 denial object: not a row-count rise", async () => {
    // Baseline: {"error":"not found"} (countRows→1). Payloads: 200 {"error":"Access denied"} (countRows→1 but a denial page).
    const srv = await server({
      "GET /api/users": (h, res) => {
        const id = new URLSearchParams(h.query).get("id") ?? "";
        const ct = { "content-type": "application/json" };
        if (id === "7") { res.writeHead(404, ct).end(JSON.stringify({ error: "not found" })); return; }
        res.writeHead(200, ct).end(JSON.stringify({ error: "Access denied" }));
      },
    });
    const out = await tmpOut("nosqli5-");
    const r = await runCommand("nosqli-probe", [`${srv.url}/api/users?id=7`, out], { param: "id" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.confirmed).toBe(0);
    expect(j.leads).toBe(0);
  });

  it("usage: missing args → exit 2", async () => {
    const r = await runCommand("nosqli-probe", [], {});
    expect(r.code).toBe(2);
  });
});
