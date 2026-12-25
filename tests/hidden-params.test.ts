import { describe, it, expect, afterAll } from "vitest";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer, type Hit } from "./helpers.js";

// mine-params (--url): hidden parameter name guessing by bucket bisection with junk controls. The stable-baseline /
// repeated-differential / junk-control protocol is the module's rule; whether a DIFFERING response is a real
// page (not a login wall, WAF page, redirect or shell) is core/verdict's. Output shape frozen
// ({probed, requests, found[{param,in,evidence}], unknown[{param?,reason}], note?, artifacts}).
type Found = { param: string; in: string; evidence: string };
type Unknown = { param?: string; reason: string };
type Result = { probed: number; requests: number; found: Found[]; unknown: Unknown[]; note?: string };

const LIST = (q: string): string => `<html><body><h1>Invoices</h1><table>${Array.from({ length: 12 }, (_, i) => `<tr><td>INV-${1000 + i}</td><td>${['Acme', 'Globex', 'Initech', 'Umbrella'][i % 4]} Ltd</td><td>€${(i + 1) * 137.5}</td><td>2026-${String((i % 12) + 1).padStart(2, '0')}-14</td></tr>`).join("")}</table><footer>Showing ${q ? 'filtered' : 'all'} invoices for the current fiscal year, sorted by issue date.</footer></body></html>`;
const DEBUG_LIST = (q: string): string => `<html><body><h1>Invoices</h1><pre>debug: query took 3.2ms; cache=miss; user=42; plan=pro</pre><table>${Array.from({ length: 12 }, (_, i) => `<tr><td>INV-${1000 + i}</td><td>${['Acme', 'Globex', 'Initech', 'Umbrella'][i % 4]} Ltd</td><td>€${(i + 1) * 137.5}</td><td>2026-${String((i % 12) + 1).padStart(2, '0')}-14</td></tr>`).join("")}</table><footer>Showing ${q ? 'filtered' : 'all'} invoices for the current fiscal year, sorted by issue date.</footer></body></html>`;

describe("hidden-params (mine-params --url)", () => {
  const servers: MockServer[] = [];
  afterAll(async () => { for (const s of servers) await s.close(); });
  const mk = async (routes: Parameters<typeof mockServer>[0]): Promise<MockServer> => { const s = await mockServer(routes); servers.push(s); return s; };
  const res = (r: { json: unknown }): Result => r.json as Result;

  it("debug=1 adds a debug banner: repeated exact differential, junk control unchanged → found, exit 0", async () => {
    const srv = await mk({
      "GET /invoices": (h, res) => { const q = new URL(h.path + h.query, "http://x").searchParams; res.writeHead(200, { "content-type": "text/html" }).end(q.has("debug") ? DEBUG_LIST(q.toString()) : LIST(q.toString())); },
    });
    const out = await tmpOut("hp-");
    const r = await runCommand("mine-params", [out], { url: `${srv.url}/invoices`, words: "debug,verbose,trace", learn: false, "max-words": "3" });
    const art = JSON.parse(await readFile(join(out, "hidden_params.json"), "utf8")) as Result;
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = res(r);
    expect(j.found.map((f) => f.param)).toEqual(["debug"]);
    expect(j.found[0]?.in).toBe("query");
    expect(j.found[0]?.evidence).toContain("junk control");
    expect(j.unknown).toEqual([]);
    expect(art.found.length).toBe(1);
    expect(j.probed).toBe(5); // 3 candidates + the repeated send + the junk control (controls are not probed)
    expect(j.requests).toBe(9); // 2 baseline + 3 candidates + (control, again, negative, end) = every request accounted for
  });

  it("no parameter changes the page → found [], exit 1", async () => {
    const srv = await mk({ "GET /invoices": (h, res) => res.writeHead(200, { "content-type": "text/html" }).end(LIST(new URL(h.path + h.query, "http://x").searchParams.toString())) });
    const out = await tmpOut("hp2-");
    const r = await runCommand("mine-params", [out], { url: `${srv.url}/invoices`, words: "debug,verbose,admin", learn: false, "max-words": "3" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect(res(r).found).toEqual([]);
  });

  it("a parameter that bounces to the login page (302) is NOT input recognition: unknown, not found", async () => {
    const srv = await mk({
      "GET /invoices": (h, res) => { const q = new URL(h.path + h.query, "http://x").searchParams; if (q.has("as_user")) return res.writeHead(302, { location: "/login?next=%2Finvoices" }).end(); res.writeHead(200, { "content-type": "text/html" }).end(LIST(q.toString())); },
    });
    const out = await tmpOut("hp3-");
    const r = await runCommand("mine-params", [out], { url: `${srv.url}/invoices`, words: "as_user,debug", learn: false, "max-words": "2" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = res(r);
    expect(j.found).toEqual([]);
    expect(j.unknown.some((u) => u.param === "as_user" && /login-redirect|redirect/.test(u.reason))).toBe(true);
  });

  it("a parameter the WAF blocks (403 cloudflare) is named waf-blocked, not found", async () => {
    const srv = await mk({
      "GET /invoices": (h, res) => { const q = new URL(h.path + h.query, "http://x").searchParams; if (q.has("exec")) return res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<html><body><h1>Attention Required! | Cloudflare</h1><p>cf-ray: 9a1b2c3d-LHR</p></body></html>"); res.writeHead(200, { "content-type": "text/html" }).end(LIST(q.toString())); },
    });
    const out = await tmpOut("hp4-");
    const r = await runCommand("mine-params", [out], { url: `${srv.url}/invoices`, words: "exec,debug", learn: false, "max-words": "2" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = res(r);
    expect(j.found).toEqual([]);
    expect(j.unknown.some((u) => /waf|cloudflare/i.test(u.reason))).toBe(true);
  });

  it("a parameter that answers a 200 login page / SPA shell is not found", async () => {
    const srv = await mk({
      "GET /invoices": (h, res) => { const q = new URL(h.path + h.query, "http://x").searchParams; if (q.has("sudo")) return res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Please log in with your corporate account to continue to the invoice list. Contact the service desk if you have lost access.</p></body></html>"); if (q.has("theme")) return res.writeHead(200, { "content-type": "text/html" }).end('<!doctype html><html><head><title>Billing</title></head><body><div id="root"></div><script src="/app.c9d1.js"></script></body></html>'); res.writeHead(200, { "content-type": "text/html" }).end(LIST(q.toString())); },
    });
    const out = await tmpOut("hp5-");
    const r = await runCommand("mine-params", [out], { url: `${srv.url}/invoices`, words: "sudo,theme", learn: false, "max-words": "2" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = res(r);
    expect(j.found).toEqual([]);
    expect(j.unknown.some((u) => u.param === "sudo" && /login-page/.test(u.reason))).toBe(true);
    expect(j.unknown.some((u) => u.param === "theme" && /shell/.test(u.reason))).toBe(true);
  });

  it("baseline that is a login wall → invalid baseline note, nothing probed", async () => {
    let hits = 0;
    const srv = await mk({ "GET /invoices": (_h, res) => { hits++; res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Welcome back. Please log in with your corporate account to view the invoice workspace and billing history.</p></body></html>"); } });
    const out = await tmpOut("hp6-");
    const r = await runCommand("mine-params", [out], { url: `${srv.url}/invoices`, words: "debug", learn: false, "max-words": "1" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = res(r);
    expect(j.found).toEqual([]);
    expect(j.note).toMatch(/invalid baseline/);
    expect(j.note).toMatch(/login/);
    expect(hits).toBeLessThanOrEqual(2);
  });

  it("flaky difference (seen once) is not found: 'positive difference did not reproduce'", async () => {
    let seen = 0;
    const srv = await mk({ "GET /invoices": (h, res) => { const q = new URL(h.path + h.query, "http://x").searchParams; if (q.has("mock") && seen++ === 0) return res.writeHead(200, { "content-type": "text/html" }).end(DEBUG_LIST(q.toString())); res.writeHead(200, { "content-type": "text/html" }).end(LIST(q.toString())); } });
    const out = await tmpOut("hp7-");
    const r = await runCommand("mine-params", [out], { url: `${srv.url}/invoices`, words: "mock", learn: false, "max-words": "1" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = res(r);
    expect(j.found).toEqual([]);
    expect(j.unknown.some((u) => u.param === "mock" && /did not reproduce/.test(u.reason))).toBe(true);
  });

  it("per-request noise (csrf token in body) makes the baseline unstable → aborted", async () => {
    const srv = await mk({ "GET /invoices": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(`<html><body><input name="csrf" value="${Math.random()}">${LIST("")}</body></html>`) });
    const out = await tmpOut("hp8-");
    const r = await runCommand("mine-params", [out], { url: `${srv.url}/invoices`, words: "debug", learn: false, "max-words": "1" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect(res(r).note).toMatch(/unstable baseline/);
  });

  it("usage: no --url and no --merged → exit 2", async () => {
    const r = await runCommand("mine-params", ["/tmp/x-never"], {});
    expect(r.code).toBe(2);
  });
});
