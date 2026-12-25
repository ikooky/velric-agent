import { describe, it, expect, afterAll } from "vitest";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import net from "node:net";
import { runCommand, tmpOut, rmOut } from "./helpers.js";

// smuggle-probe: raw-socket path-canonicalization variants vs a canonical baseline plus a CL+TE probe. The
// single-hop status/hash differential and the timing record are the module's; whether a differing answer is a
// real backend page (not a login page, SPA fallback, soft-404 or WAF block) is core/verdict's. Output shape frozen
// ({baseUrl, probed, confirmed:false, attempts[], differentials[{dimension,variant,baselineStatus,variantStatus,baselineMs,variantMs,outcome:"candidate",note}], artifacts}).
type Diff = { dimension: string; variant: string; baselineStatus: number; variantStatus: number; outcome: string; note: string };
type Attempt = { dimension: string; path: string; status: number; complete: boolean; error?: string };
const diffs = (r: { json: unknown }): Diff[] => (r.json as { differentials: Diff[] }).differentials;
const dims = (r: { json: unknown }): string[] => diffs(r).map((d) => d.dimension);
const attempts = (r: { json: unknown }): Attempt[] => (r.json as { attempts: Attempt[] }).attempts;

/** A raw TCP server that routes on the UNNORMALIZED request line — a front-end's view of the wire. */
const rawServer = (routes: Record<string, { status: number; type: string; body: string; headers?: Record<string, string> }>): Promise<{ url: string; seen: string[]; close: () => Promise<void> }> => new Promise((resolve) => {
  const seen: string[] = [];
  const s = net.createServer((socket) => {
    let buf = Buffer.alloc(0);
    socket.on("data", (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (!buf.includes("\r\n\r\n")) return;
      const head = buf.toString("latin1").split("\r\n\r\n")[0]!;
      const line = head.split("\r\n")[0]!;
      seen.push(head);
      const route = routes[line] ?? Object.entries(routes).find(([k]) => k.endsWith("*") && line.startsWith(k.slice(0, -1)))?.[1];
      const body = route?.body ?? "<html><body><h1>Not Found</h1><p>No route matches the requested resource on this host. Check the path and try the canonical form of the URL.</p></body></html>";
      const status = route?.status ?? 404;
      const extra = Object.entries(route?.headers ?? {}).map(([k, v]) => `${k}: ${v}\r\n`).join("");
      socket.write(`HTTP/1.1 ${status} ${status === 200 ? "OK" : status === 405 ? "Method Not Allowed" : status === 403 ? "Forbidden" : "Not Found"}\r\ncontent-type: ${route?.type ?? "text/html"}\r\n${extra}content-length: ${Buffer.byteLength(body)}\r\nconnection: close\r\n\r\n${body}`);
      socket.end();
    });
  });
  s.listen(0, "127.0.0.1", () => resolve({ url: `http://127.0.0.1:${(s.address() as { port: number }).port}`, seen, close: () => new Promise<void>((r) => s.close(() => r())) }));
});

const HEALTH = "ok\nservice=inventory\nversion=2.19.3\nuptime=41221\n";
const ADMIN_HEALTH = "ok\nservice=inventory-admin\nversion=2.19.3\nnode=eu-west-2\n";
const LOGIN = '<html><body><h1>Sign in</h1><p>Please log in with your corporate account to continue to the developer status console. Single sign-on is available from the identity provider.</p></body></html>';
const SHELL = '<!doctype html><html><head><title>Status</title></head><body><div id="root"></div><script src="/static/main.4d2e.js"></script></body></html>';
const WAF = '<html><body><h1>Attention Required! | Cloudflare</h1><p>cf-ray: 5f1e2d3c-4b5a</p></body></html>';
const METHOD_NA = "<html><body><h1>Method Not Allowed</h1><p>The POST method is not supported for this resource. Use GET to read the health status of the inventory service.</p></body></html>";

describe("smuggle-probe", () => {
  const servers: { url: string; seen: string[]; close: () => Promise<void> }[] = [];
  afterAll(async () => { for (const s of servers) await s.close(); });
  const mk = async (routes: Parameters<typeof rawServer>[0]) => { const s = await rawServer(routes); servers.push(s); return s; };
  const ok = (body = HEALTH) => ({ status: 200, type: "text/plain", body });

  it("one variant reaches a different real answer (double-slash routed to the admin health) → candidate; 1 baseline + 6 variants + 1 CL+TE", async () => {
    const srv = await mk({
      "GET /healthz-velric HTTP/1.1": ok(),
      "GET //healthz-velric HTTP/1.1": ok(ADMIN_HEALTH),
      "POST /healthz-velric HTTP/1.1": { status: 405, type: "text/html", body: METHOD_NA },
      "GET /x/../healthz-velric HTTP/1.1": ok(), "GET /./healthz-velric HTTP/1.1": ok(),
      "*": { status: 404, type: "text/html", body: "<html><body><h1>Not Found</h1><p>No route matches the requested resource on this host. Check the path and try the canonical form of the URL.</p></body></html>" },
    });
    const out = await tmpOut("sm-");
    const r = await runCommand("smuggle-probe", [srv.url, out], {});
    const art = JSON.parse(await readFile(join(out, "smuggle_probe.json"), "utf8")) as { probed: number; differentials: Diff[] };
    await rmOut(out);
    expect(r.code).toBe(0);
    expect((r.json as { probed: number }).probed).toBe(8);
    expect(dims(r)).toEqual(["double-slash"]);
    expect(diffs(r)[0]?.variantStatus).toBe(200);
    expect(diffs(r)[0]?.note).toMatch(/single-hop/);
    expect(art.probed).toBe(8);
    expect((r.json as { confirmed: boolean }).confirmed).toBe(false);
    expect(srv.seen.filter((l) => l.includes("transfer-encoding")).length).toBe(1); // the CL+TE probe was sent on the wire
  });

  it("a variant landing on a 200 login page is not a parser-disagreement candidate", async () => {
    const srv = await mk({
      "GET /healthz-velric HTTP/1.1": ok(),
      "GET /;/healthz-velric HTTP/1.1": { status: 200, type: "text/html", body: LOGIN },
      "POST /healthz-velric HTTP/1.1": { status: 405, type: "text/html", body: METHOD_NA },
      "*": ok(),
    });
    const out = await tmpOut("sm2-");
    const r = await runCommand("smuggle-probe", [srv.url, out], {});
    await rmOut(out);
    expect(dims(r)).toEqual([]);
    expect((r.json as { probed: number }).probed).toBe(8);
  });

  it("a variant landing on the SPA fallback shell is not a candidate", async () => {
    const srv = await mk({
      "GET /healthz-velric HTTP/1.1": ok(),
      "GET /%2fhealthz-velric HTTP/1.1": { status: 200, type: "text/html", body: SHELL },
      "POST /healthz-velric HTTP/1.1": { status: 405, type: "text/html", body: METHOD_NA },
      "*": ok(),
    });
    const out = await tmpOut("sm3-");
    const r = await runCommand("smuggle-probe", [srv.url, out], {});
    await rmOut(out);
    expect(dims(r)).toEqual([]);
  });

  it("a variant the WAF blocks (403 cloudflare) is recorded as waf-blocked, never a candidate", async () => {
    const srv = await mk({
      "GET /healthz-velric HTTP/1.1": ok(),
      "GET /x/../healthz-velric HTTP/1.1": { status: 403, type: "text/html", body: WAF, headers: { server: "cloudflare" } },
      "POST /healthz-velric HTTP/1.1": { status: 405, type: "text/html", body: METHOD_NA },
      "*": ok(),
    });
    const out = await tmpOut("sm4-");
    const r = await runCommand("smuggle-probe", [srv.url, out], {});
    await rmOut(out);
    expect(dims(r)).toEqual([]);
    const a = attempts(r).find((x) => x.dimension === "dot-segment");
    expect(a?.status).toBe(403);
    expect(a).toMatchObject({ verdict: { kind: "miss", reason: "waf-blocked", waf: "cloudflare" } });
  });

  it("variants answered by the soft-404 fallback are not candidates (the fallback differs from the baseline by design)", async () => {
    const srv = await mk({
      "GET /healthz-velric HTTP/1.1": ok(),
      "GET /x/../healthz-velric HTTP/1.1": ok(), "GET /./healthz-velric HTTP/1.1": ok(),
      "POST /healthz-velric HTTP/1.1": { status: 405, type: "text/html", body: METHOD_NA },
      "*": { status: 404, type: "text/html", body: "<html><body><h1>Not Found</h1><p>No route matches the requested resource on this host. Check the path and try the canonical form of the URL.</p></body></html>" },
    });
    const out = await tmpOut("sm5-");
    const r = await runCommand("smuggle-probe", [srv.url, out], {});
    await rmOut(out);
    expect(dims(r)).toEqual([]);
    expect(r.code).toBe(1);
  });

  it("CL+TE probe answered by a 200 login page is not 'conflicting framing accepted'", async () => {
    const srv = await mk({
      "GET /healthz-velric HTTP/1.1": ok(),
      "POST /healthz-velric HTTP/1.1": { status: 200, type: "text/html", body: LOGIN },
      "*": ok(),
    });
    const out = await tmpOut("sm6-");
    const r = await runCommand("smuggle-probe", [srv.url, out], {});
    await rmOut(out);
    expect(dims(r)).toEqual([]);
    expect(attempts(r).find((x) => x.dimension === "CL+TE")).toMatchObject({ verdict: { kind: "miss", reason: "login-page" } });
  });

  it("baseline unreachable (connection refused) → no probes, no differentials, exit 1", async () => {
    const out = await tmpOut("sm7-");
    const r = await runCommand("smuggle-probe", ["http://127.0.0.1:1", out], { timeout: "500" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as { probed: number }).probed).toBe(1); // nothing to compare against: no variants, no CL+TE
    expect(diffs(r)).toEqual([]);
  });

  it("canonical path itself behind a login wall → variants are not probed (nothing real to differ from), reason recorded on the baseline attempt", async () => {
    const srv = await mk({ "*": { status: 200, type: "text/html", body: LOGIN } });
    const out = await tmpOut("sm8-");
    const r = await runCommand("smuggle-probe", [srv.url, out], {});
    await rmOut(out);
    expect(r.code).toBe(1);
    expect(dims(r)).toEqual([]);
    expect(attempts(r)[0]).toMatchObject({ dimension: "baseline", verdict: { kind: "miss", reason: "login-page" } });
    expect(attempts(r).filter((a) => a.dimension === "baseline" || a.dimension === "CL+TE").length).toBe(2);
  });

  it("usage: missing positional → exit 2", async () => {
    const r = await runCommand("smuggle-probe", ["http://x.test"], {});
    expect(r.code).toBe(2);
  });
});
