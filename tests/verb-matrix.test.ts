import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer } from "./helpers.js";

// verb-matrix: verb-level ACL gaps judged by core/verdict. Output shape (matrix/verbGaps) is frozen.
type Gap = { url: string; verb: string; getBaseline: number; verbStatus: number; note: string };
const gaps = (r: { json: unknown }): Gap[] => (r.json as { verbGaps: Gap[] }).verbGaps;

describe("verb-matrix", () => {
  let srv: MockServer;
  const rows = (n: number): string => `<html><body><nav>${"admin navigation link ".repeat(80)}</nav><table>${"<tr><td>user</td><td>role</td><td>status</td></tr>".repeat(n)}</table></body></html>`;
  beforeAll(async () => {
    srv = await mockServer({
      // GET denied; PUT/DELETE/PATCH (behind --allow-destructive) reach the handler → real verb gap.
      "PUT /api/orders": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(rows(30)),
      "DELETE /api/orders": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(rows(30)),
      "PATCH /api/orders": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(rows(30)),
      "GET /api/orders": (_h, res) => res.writeHead(403, { "content-type": "text/html" }).end("<html><body><h1>403</h1><p>You do not have permission to list orders.</p></body></html>"),
      "OPTIONS /api/orders": (_h, res) => res.writeHead(204).end(),
      // GET denied; POST is routed to the login wall (200 + login page) — not a gap.
      "POST /api/users": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Please log in with your company account to continue to the user administration area.</p></body></html>"),
      "GET /api/users": (_h, res) => res.writeHead(401, { "content-type": "text/html" }).end("<html><body><h1>401</h1><p>authentication required</p></body></html>"),
      "OPTIONS /api/users": (_h, res) => res.writeHead(204).end(),
      // GET denied; POST answers 200 with a denial JSON body (gateway shape) — not a gap.
      "POST /api/audit": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end('{"error":"access denied","code":"FORBIDDEN"}'),
      "GET /api/audit": (_h, res) => res.writeHead(403, { "content-type": "text/html" }).end("<html><body><h1>403</h1><p>You do not have permission to read the audit log.</p></body></html>"),
      "OPTIONS /api/audit": (_h, res) => res.writeHead(204).end(),
      // GET denied; POST answers the SPA index shell — not a gap.
      "POST /api/reports": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end("<html><body><div id=\"root\"></div><script src=\"/bundle.js\"></script></body></html>"),
      "GET /api/reports": (_h, res) => res.writeHead(403, { "content-type": "text/html" }).end("<html><body><h1>403</h1><p>You do not have permission to read reports.</p></body></html>"),
      "OPTIONS /api/reports": (_h, res) => res.writeHead(204).end(),
      // Not gated on GET: never a gap.
      "GET /api/open": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(rows(5)),
      "POST /api/open": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(rows(5)),
      "OPTIONS /api/open": (_h, res) => res.writeHead(204).end(),
    });
  });
  afterAll(() => srv.close());

  it("2xx with real content on a verb while GET is 403 → verb gap; exit 0 (--allow-destructive)", async () => {
    const out = await tmpOut("vm-");
    const r = await runCommand("verb-matrix", [out], { urls: `${srv.url}/api/orders`, "allow-destructive": true });
    await rmOut(out);
    expect(r.code).toBe(0);
    const g = gaps(r);
    expect(g.map((x) => x.verb)).toContain("PUT");
    expect(g.every((x) => x.verb !== "OPTIONS")).toBe(true);
    expect(g[0]?.getBaseline).toBe(403);
  });

  it("destructive verbs are not sent without --allow-destructive", async () => {
    const out = await tmpOut("vm-");
    const r = await runCommand("verb-matrix", [out], { urls: `${srv.url}/api/orders` });
    await rmOut(out);
    const verbs = new Set(((r.json as { matrix: { verb: string }[] }).matrix).map((m) => m.verb));
    expect(verbs.has("PUT")).toBe(false);
    expect(verbs.has("POST")).toBe(false);
    expect(verbs.has("DELETE")).toBe(false);
    expect(verbs.has("GET")).toBe(true);
    expect(verbs.has("OPTIONS")).toBe(true);
    expect(gaps(r)).toEqual([]);
    expect(r.code).toBe(1);
  });

  it("2xx login page on POST is not a verb gap", async () => {
    const out = await tmpOut("vm-");
    const r = await runCommand("verb-matrix", [out], { urls: `${srv.url}/api/users`, "allow-destructive": true });
    await rmOut(out);
    expect(gaps(r).map((x) => x.verb)).not.toContain("POST");
  });

  it("2xx denied-ish body on POST is not a verb gap", async () => {
    const out = await tmpOut("vm-");
    const r = await runCommand("verb-matrix", [out], { urls: `${srv.url}/api/audit`, "allow-destructive": true });
    await rmOut(out);
    expect(gaps(r).map((x) => x.verb)).not.toContain("POST");
  });

  it("2xx SPA shell on POST is not a verb gap", async () => {
    const out = await tmpOut("vm-");
    const r = await runCommand("verb-matrix", [out], { urls: `${srv.url}/api/reports`, "allow-destructive": true });
    await rmOut(out);
    expect(gaps(r).map((x) => x.verb)).not.toContain("POST");
    expect(r.code).toBe(1);
  });

  it("ungated endpoint: no gap even though POST is 2xx", async () => {
    const out = await tmpOut("vm-");
    const r = await runCommand("verb-matrix", [out], { urls: `${srv.url}/api/open`, "allow-destructive": true });
    await rmOut(out);
    expect(gaps(r)).toEqual([]);
    expect(r.code).toBe(1);
  });

  it("usage error without --urls → exit 2", async () => {
    const r = await runCommand("verb-matrix", ["/tmp/x"], {});
    expect(r.code).toBe(2);
  });
});
