import { describe, it, expect, afterAll } from "vitest";
import { writeFile, readFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer, type RouteHandler } from "./helpers.js";

// authz-replay: re-fires recorded exchanges under each low-privilege context and diffs against the LIVE
// high-priv baseline. The fingerprint / normalized-similarity / key-value tiers, the anonymous public-endpoint
// downgrade, the canary-marker proof and the session-expiry circuit breaker stay module rules; whether a
// replay answer is a real answer (not a login wall, WAF page, redirect or shell) is core/verdict's.
// Output shape frozen: {replayed, bypassed[{url,role,note}], enforced:number, unknown:number, artifacts}
// and the artifact {replayed, cells[{exchangeId,method,url,role,baselineStatus,replayStatus,redirectedAway,verdict,note}],bypassed,enforced,unknown}.
type Cell = { exchangeId: string; method: string; url: string; role: string; baselineStatus: number; replayStatus: number; redirectedAway: boolean; verdict: string; note: string };
type Out = { replayed: number; bypassed: { url: string; role: string; note: string }[]; enforced: number; unknown: number };
type Art = { replayed: number; cells: Cell[]; bypassed: Cell[]; enforced: Cell[]; unknown: Cell[] };

const sha = (s: string): string => createHash("sha256").update(s).digest("hex");

/** A traffic record root: traffic.ndjson + blobs/ laid out like the recorder (hash-addressed request bodies). */
const recordRoot = async (rows: { id: string; method: string; url: string; status: number; headers?: Record<string, string>; body?: string }[]): Promise<string> => {
  const root = await tmpOut("az-rec-");
  for (const r of rows) {
    const hash = r.body === undefined ? null : sha(r.body);
    if (hash) {
      await mkdir(join(root, "blobs", hash.slice(0, 2)), { recursive: true });
      await writeFile(join(root, "blobs", hash.slice(0, 2), `${hash}.bin`), r.body!);
    }
    await writeFile(join(root, "traffic.ndjson"), `${JSON.stringify({ id: r.id, method: r.method, url: r.url, status: r.status, reqHeaders: r.headers ?? { "content-type": "application/json", cookie: "sid=admin" }, reqBodyHash: hash })}\n`, { flag: "a" });
  }
  return root;
};

const ADMIN_ROWS = JSON.stringify({ rows: [{ id: 1, name: "Ada", email: "ada@corp.example", department: "Finance" }, { id: 2, name: "Ben", email: "ben@corp.example", department: "Sales" }, { id: 3, name: "Cleo", email: "cleo@corp.example", department: "Ops" }] });
const USER_ROWS = JSON.stringify({ rows: [{ id: 7, name: "Umar", email: "umar@corp.example", department: "Sales" }] });
const ORDER = JSON.stringify({ orderId: 88012, status: "pending", items: [{ sku: "sku-4471", qty: 2 }], total: 39.0 });
const INVOICE = JSON.stringify({ invoiceId: 5, lines: [{ sku: "sku-4471", qty: 2, price: 19.5 }], total: 39.0, note: "please ship to the harbour office" });

describe("authz-replay", () => {
  const servers: MockServer[] = [];
  afterAll(async () => { for (const s of servers) await s.close(); });
  const mk = async (routes: Record<string, RouteHandler>): Promise<MockServer> => { const s = await mockServer(routes); servers.push(s); return s; };
  const roles = JSON.stringify({ viewer: "Cookie: sid=viewer" });
  const cellsOf = async (out: string): Promise<Cell[]> => { const a = JSON.parse(await readFile(join(out, "authz_replay.json"), "utf8")) as Art; return a.cells; };
  const anonOnly = { anonymous: true };

  it("low-priv role reads the same admin listing the baseline reads → bypassed (same fingerprint), exit 0", async () => {
    const srv = await mk({
      "GET /api/users": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin") || (h.headers.cookie ?? "").includes("sid=viewer")) return res.writeHead(200, { "content-type": "application/json" }).end(ADMIN_ROWS);
        res.writeHead(401, { "content-type": "application/json" }).end('{"error":"authentication_required"}');
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(0);
    const j = r.json as Out;
    expect(j.replayed).toBe(1);
    expect(j.bypassed.some((b) => b.role === "viewer" && b.url.endsWith("/api/users"))).toBe(true);
    expect(j.bypassed.find((b) => b.role === "viewer")?.note).toMatch(/fingerprint/);
    const viewer = cells.find((c) => c.role === "viewer")!;
    expect(viewer.verdict).toBe("bypassed");
    expect(viewer.baselineStatus).toBe(200);
    expect(viewer.replayStatus).toBe(200);
    expect(viewer.redirectedAway).toBe(false);
    const anon = cells.find((c) => c.role === "__anonymous__")!;
    expect(anon.verdict).toBe("enforced"); // anonymous got 401 — the endpoint is not public, the viewer bypass stands
    expect(anon.note).toMatch(/denied with 401/);
  });

  it("low-priv role is denied (403) while the baseline succeeds → enforced, nothing bypassed, exit 1", async () => {
    const srv = await mk({
      "GET /api/users": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(ADMIN_ROWS);
        res.writeHead(403, { "content-type": "application/json" }).end('{"error":"forbidden"}');
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az2-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.bypassed).toEqual([]);
    expect(j.enforced).toBe(2); // viewer + anonymous
    expect(j.unknown).toBe(0);
  });

  it("2xx denial-shaped body for the role (gateway's 200 + JSON error) is enforced, never bypassed", async () => {
    const srv = await mk({
      "GET /api/users": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(ADMIN_ROWS);
        res.writeHead(200, { "content-type": "application/json" }).end('{"error":"access denied","message":"viewers may not list accounts"}');
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az3-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    expect((r.json as Out).bypassed).toEqual([]);
    expect(cells.find((c) => c.role === "viewer")?.verdict).toBe("enforced");
    expect(cells.find((c) => c.role === "viewer")?.note).toMatch(/denial/);
  });

  it("role replay redirected to the login page (302 → /login) is enforced (auth wall), redirectedAway=true", async () => {
    const srv = await mk({
      "GET /api/users": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(ADMIN_ROWS);
        res.writeHead(302, { location: "/login?next=%2Fapi%2Fusers" }).end();
      },
      "GET /login": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Please log in with your corporate account to continue to the admin console. If you have lost access, contact the service desk.</p></body></html>"),
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az4-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    const viewer = cells.find((c) => c.role === "viewer")!;
    expect(viewer.verdict).toBe("enforced");
    expect(viewer.redirectedAway).toBe(true);
    expect(viewer.replayStatus).toBe(302);
  });

  it("a 200 login PAGE for the role (no redirect) is enforced — content, not status, decides", async () => {
    const srv = await mk({
      "GET /api/users": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(ADMIN_ROWS);
        res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Your session has expired. Please log in again with your corporate account to reach the user administration page.</p></body></html>");
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az5-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    expect(cells.find((c) => c.role === "viewer")?.verdict).toBe("enforced");
    expect(cells.find((c) => c.role === "__anonymous__")?.verdict).toBe("enforced");
  });

  it("anonymous reads the same content → endpoint is public: the role's bypassed cell is downgraded to unknown, exit 1", async () => {
    const srv = await mk({ "GET /api/users": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(ADMIN_ROWS) });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az6-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.bypassed).toEqual([]);
    expect(cells.find((c) => c.role === "viewer")?.verdict).toBe("unknown");
    expect(cells.find((c) => c.role === "viewer")?.note).toMatch(/public/);
    expect(cells.find((c) => c.role === "__anonymous__")?.verdict).toBe("bypassed"); // the anonymous cell itself records the public read
  });

  it("normalized bodies match after volatile noise is stripped → bypassed (token similarity), not unknown", async () => {
    // Per-principal volatile fields (a session-scoped request id and a server start time): stable across the
    // two live baseline fetches, different between the admin baseline and the viewer replay.
    const list = (who: string, rid: string): string => JSON.stringify({ rows: [{ id: 1, name: who, email: `${who.toLowerCase()}@corp.example`, department: "Finance" }, { id: 2, name: "Ben", email: "ben@corp.example", department: "Sales" }], requestId: rid, updatedAt: 1766000000000 });
    const srv = await mk({
      "GET /api/users": (h, res) => {
        const c = h.headers.cookie ?? "";
        if (c.includes("sid=admin") || c.includes("sid=viewer")) return res.writeHead(200, { "content-type": "application/json" }).end(list("Ada", c.includes("sid=admin") ? "req-admin-7f3a" : "req-viewer-91c2"));
        res.writeHead(401).end("unauthorized");
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az7-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(0);
    const viewer = cells.find((c) => c.role === "viewer")!;
    expect(viewer.verdict).toBe("bypassed");
    expect(viewer.note).toMatch(/normalized bodies match/);
  });

  it("same shape but the owner identity drifted (own-profile shape) → suspect, never bypassed, exit 1", async () => {
    const profile = (n: string, e: string): string => JSON.stringify({ id: 7, name: n, email: e, plan: "team", seats: 5, features: ["a", "b", "c", "d"], region: "eu-west" });
    const srv = await mk({
      "GET /api/me": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(profile("Ada", "ada@corp.example"));
        if ((h.headers.cookie ?? "").includes("sid=viewer")) return res.writeHead(200, { "content-type": "application/json" }).end(profile("Vera", "vera@corp.example"));
        res.writeHead(401).end("unauthorized");
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/me`, status: 200 }]);
    const out = await tmpOut("az8-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    const viewer = cells.find((c) => c.role === "viewer")!;
    expect(viewer.verdict).toBe("suspect");
    expect(viewer.note).toMatch(/identity/);
    expect((r.json as Out).bypassed).toEqual([]);
  });

  it("recorded POST with a JSON body is replayed verbatim: role gets the same order → bypassed (write traffic, not just GET)", async () => {
    const srv = await mk({
      "POST /api/orders": (h, res) => {
        if (JSON.parse(h.body).items?.[0]?.sku !== "sku-4471") return res.writeHead(400).end('{"error":"bad body"}');
        if ((h.headers.cookie ?? "").includes("sid=admin") || (h.headers.cookie ?? "").includes("sid=viewer")) return res.writeHead(200, { "content-type": "application/json" }).end(ORDER);
        res.writeHead(403).end('{"error":"forbidden"}');
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "POST", url: `${srv.url}/api/orders`, status: 200, body: JSON.stringify({ items: [{ sku: "sku-4471", qty: 2 }] }) }]);
    const out = await tmpOut("az9-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(0);
    expect(cells.find((c) => c.role === "viewer")?.verdict).toBe("bypassed");
    expect(srv.hits.filter((h) => h.method === "POST" && (h.headers.cookie ?? "").includes("sid=viewer")).length).toBe(1);
  });

  it("empty 2xx for the role while the live baseline had content → enforced (row-level filtered)", async () => {
    const srv = await mk({
      "GET /api/users": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(ADMIN_ROWS);
        if ((h.headers.cookie ?? "").includes("sid=viewer")) return res.writeHead(200, { "content-type": "application/json" }).end("[]");
        res.writeHead(401).end("unauthorized");
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az10-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    expect(cells.find((c) => c.role === "viewer")?.verdict).toBe("enforced");
    expect(cells.find((c) => c.role === "viewer")?.note).toMatch(/empty/);
  });

  it("404 for a resource the baseline reached is unknown (ACL-based invisibility), never enforced", async () => {
    const srv = await mk({
      "GET /api/invoices/5": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(INVOICE);
        res.writeHead(404, { "content-type": "application/json" }).end('{"error":"not_found"}');
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/invoices/5`, status: 200 }]);
    const out = await tmpOut("az11-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    expect(cells.find((c) => c.role === "viewer")?.verdict).toBe("unknown");
    expect(cells.find((c) => c.role === "viewer")?.note).toMatch(/404/);
  });

  it("WAF / rate limit on the replay is infra noise → unknown, not enforced", async () => {
    const srv = await mk({
      "GET /api/users": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(ADMIN_ROWS);
        res.writeHead(429, { "content-type": "text/html" }).end("<html><body><h1>Too many requests</h1><p>Rate limit exceeded, slow down.</p></body></html>");
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az12-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    expect(cells.find((c) => c.role === "viewer")?.verdict).toBe("unknown");
    expect(cells.find((c) => c.role === "viewer")?.note).toMatch(/infra/);
  });

  it("WAF block page (403 cloudflare) on the replay names the WAF, never 'denied with 403' as an authz verdict", async () => {
    const srv = await mk({
      "GET /api/users": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(ADMIN_ROWS);
        res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Sorry, you have been blocked</h1><p>cf-ray: 9f2a11c3d4e5f-LHR</p></body></html>");
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az13-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    for (const role of ["viewer", "__anonymous__"]) {
      const c = cells.find((x) => x.role === role)!;
      expect(c.verdict).toBe("unknown");
      expect(c.note).toMatch(/waf/i);
    }
  });

  it("session-expiry circuit breaker: 5 consecutive 401 walls stop the role; remaining exchanges are marked skipped, not enforced", async () => {
    const srv = await mk({
      "GET /api/users": (h, res) => { if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(ADMIN_ROWS); res.writeHead(401, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Login required. Please authenticate with your corporate account.</p></body></html>"); },
      "GET /api/invoices/5": (h, res) => { if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(INVOICE); res.writeHead(401, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Login required. Please authenticate with your corporate account.</p></body></html>"); },
      "GET /api/orders": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(ORDER),
    });
    const rec = await recordRoot([
      { id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 },
      { id: "ex-2", method: "GET", url: `${srv.url}/api/invoices/5`, status: 200 },
      { id: "ex-3", method: "GET", url: `${srv.url}/api/users`, status: 200 },
      { id: "ex-4", method: "GET", url: `${srv.url}/api/invoices/5`, status: 200 },
      { id: "ex-5", method: "GET", url: `${srv.url}/api/users`, status: 200 },
      { id: "ex-6", method: "GET", url: `${srv.url}/api/invoices/5`, status: 200 },
    ]);
    const out = await tmpOut("az14-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true, "max-exchanges": "6" });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    const viewer = cells.filter((c) => c.role === "viewer");
    expect(viewer).toHaveLength(6);
    expect(viewer.filter((c) => c.note.startsWith("denied with 401"))).toHaveLength(5);
    expect(viewer[5]?.verdict).toBe("unknown");
    expect(viewer[5]?.note).toMatch(/session-expired/);
    // the circuit-broken role's later exchange was never replayed: 5 viewer hits + the baseline pair per exchange
    expect(srv.hits.filter((h) => (h.headers.cookie ?? "").includes("sid=viewer")).length).toBe(5);
  });

  it("live baseline that lands on a login wall (recorded session expired) → every role is unknown-skip and NO replay is sent", async () => {
    let hits = 0;
    const srv = await mk({ "GET /api/users": (_h, res) => { hits++; res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Your session has expired. Please log in again with your corporate account to continue.</p></body></html>"); } });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az15-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    expect(hits).toBe(1); // only the live baseline — no second stability fetch, no role replays against a dead session
    expect(cells.every((c) => c.verdict === "unknown" && /live baseline failed/.test(c.note))).toBe(true);
    expect(cells.map((c) => c.role)).toEqual(["viewer", "__anonymous__"]);
  });

  it("live baseline that is unstable (per-request nonce) → unknown-skip, no role replay", async () => {
    let hits = 0;
    const srv = await mk({ "GET /api/users": (_h, res) => { hits++; res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ rows: ADMIN_ROWS.length, nonce: Math.random() })); } });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az16-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    expect(hits).toBe(2); // baseline + the stability re-read, nothing else
    expect(cells.every((c) => c.verdict === "unknown" && /live baseline failed/.test(c.note))).toBe(true);
  });

  it("recorded request body blob missing → unknown-skip (a bodyless replay would draw a 400 that masquerades as enforced)", async () => {
    let hits = 0;
    const srv = await mk({ "POST /api/orders": (_h, res) => { hits++; res.writeHead(400).end('{"error":"bad body"}'); } });
    const root = await tmpOut("az-rec-missing-");
    await writeFile(join(root, "traffic.ndjson"), `${JSON.stringify({ id: "ex-1", method: "POST", url: `${srv.url}/api/orders`, status: 200, reqHeaders: { "content-type": "application/json", cookie: "sid=admin" }, reqBodyHash: sha("{}") })}\n`);
    const out = await tmpOut("az17-");
    const r = await runCommand("authz-replay", [root, out], { roles, apply: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(root);
    expect(r.code).toBe(1);
    expect(hits).toBe(0);
    expect(cells).toHaveLength(1);
    expect(cells[0]?.verdict).toBe("unknown");
    expect(cells[0]?.note).toMatch(/blob missing/);
  });

  it("304 / no-content baseline is skipped without a verdict", async () => {
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: "http://127.0.0.1:9/never", status: 304 }]);
    const out = await tmpOut("az18-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    expect(cells).toHaveLength(1);
    expect(cells[0]).toMatchObject({ role: "-", verdict: "unknown" });
    expect(cells[0]?.note).toMatch(/conditional/);
  });

  it("foreign canary marker in the role's replay body is content-level proof → bypassed, outranks every structural tier", async () => {
    const srv = await mk({
      "GET /api/invoices/5": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin") || (h.headers.cookie ?? "").includes("sid=viewer")) return res.writeHead(200, { "content-type": "application/json" }).end(INVOICE);
        res.writeHead(401).end("unauthorized");
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/invoices/5`, status: 200 }]);
    const out = await tmpOut("az19-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, markers: JSON.stringify({ admin: ["harbour office"] }) });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(0);
    const viewer = cells.find((c) => c.role === "viewer")!;
    expect(viewer.verdict).toBe("bypassed");
    expect(viewer.note).toMatch(/marker leak/);
    expect(viewer.note).toContain("harbour office");
  });

  it("manual deny fingerprint (regex source) marks a 2xx as a denial for this app", async () => {
    const srv = await mk({
      "GET /api/users": (h, res) => {
        if ((h.headers.cookie ?? "").includes("sid=admin")) return res.writeHead(200, { "content-type": "application/json" }).end(ADMIN_ROWS);
        res.writeHead(200, { "content-type": "application/json" }).end('{"ok":false,"reason":"not_permitted_for_this_tier"}');
      },
    });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az20-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: true, "deny-fingerprints": "not_permitted_for_this_tier" });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    expect(cells.find((c) => c.role === "viewer")?.verdict).toBe("enforced");
  });

  it("read-only mode drops recorded mutating traffic from the inventory", async () => {
    const rec = await recordRoot([
      { id: "ex-1", method: "GET", url: "http://127.0.0.1:9/users", status: 200 },
      { id: "ex-2", method: "POST", url: "http://127.0.0.1:9/orders", status: 200, body: "{}" },
    ]);
    const out = await tmpOut("az21-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, "read-only": true });
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1);
    expect((r.json as Out).replayed).toBe(1);
    expect((r.json as Out).unknown).toBe(2); // the unreachable GET → both roles unknown (no server on :9)
  });

  it("--anonymous flag OFF: no anonymous pseudo-role in the matrix", async () => {
    const srv = await mk({ "GET /api/users": (_h, res) => res.writeHead(401).end("unauthorized") });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az22-");
    const r = await runCommand("authz-replay", [rec, out], { roles, apply: true, anonymous: false });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(cells.map((c) => c.role)).toEqual(["viewer"]);
  });

  it("without --apply: dry inventory, nothing sent", async () => {
    let hits = 0;
    const srv = await mk({ "GET /api/users": (_h, res) => { hits++; res.writeHead(200).end(ADMIN_ROWS); } });
    const rec = await recordRoot([{ id: "ex-1", method: "GET", url: `${srv.url}/api/users`, status: 200 }]);
    const out = await tmpOut("az23-");
    const r = await runCommand("authz-replay", [rec, out], { roles });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect(hits).toBe(0);
    expect(cells).toHaveLength(1);
    expect(cells[0]).toMatchObject({ role: "viewer", replayStatus: -1, verdict: "unknown", note: "dry-run inventory" });
  });

  it("recorded 4xx/5xx exchanges are not in the inventory (baseline must have succeeded)", async () => {
    const rec = await recordRoot([
      { id: "ex-1", method: "GET", url: "http://127.0.0.1:9/a", status: 403 },
      { id: "ex-2", method: "GET", url: "http://127.0.0.1:9/b", status: 200 },
    ]);
    const out = await tmpOut("az24-");
    const r = await runCommand("authz-replay", [rec, out], { roles });
    const cells = await cellsOf(out);
    await rmOut(out); await rmOut(rec);
    expect((r.json as Out).replayed).toBe(1);
    expect(cells[0]?.exchangeId).toBe("ex-2");
  });

  it("usage: missing roles → exit 2", async () => {
    const r = await runCommand("authz-replay", ["/nonexistent", "/nonexistent2"], {});
    expect(r.code).toBe(2);
  });
});
