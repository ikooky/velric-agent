import { describe, it, expect, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer, type RouteHandler } from "./helpers.js";

// hpp-probe: the marker-reflection / similarity-vs-baseline differential stays module-local;
// whether a response is real content (not a login wall, WAF block, soft-404) is decided by core/verdict.
const page = (inner: string): string => `<html><head><title>Acme Catalogue</title></head><body><nav>${"Home Products About Contact Support ".repeat(6)}</nav>${inner}<footer>© Acme Corp. All rights reserved. Address: 12 Harbour Road, Floor 3.</footer></body></html>`;
const item = (id: string): string => page(`<h1>Product ${id}</h1><p>Widget ${id} is a precision-machined aluminium part, anodised black, sold in packs of ten. Usually dispatched within two working days.</p><dl><dt>SKU</dt><dd>W-${id}</dd><dt>Stock</dt><dd>in stock</dd></dl>`);
const LOGIN = (next = ""): string => page(`<h1>Sign in</h1><p>Please enter your credentials to continue.</p><form><input name="username"><input name="password" type="password"><input type="hidden" name="next" value="${next}"></form>`);
const NOT_FOUND = page(`<h1>Not found</h1><p>The page you requested does not exist. Please check the address and try again.</p>`);

const started: MockServer[] = [];
const server = async (routes: Record<string, RouteHandler>): Promise<MockServer> => { const s = await mockServer(routes); started.push(s); return s; };
afterAll(async () => { for (const s of started.splice(0)) await s.close(); });

type Finding = { param: string; evidence: { strategy: string; status: number; reflected: boolean }; baseline: { status: number }; strategy: string; sim: number };
type Out = { probed: number; findings: number; detail: Finding[] };

describe("hpp-probe", () => {
  it("duplicate param is concatenated by the backend → the second value drives the page → finding; exit 0", async () => {
    const srv = await server({
      "GET /product": (h, res) => {
        const q = new URLSearchParams(h.query);
        const ids = q.getAll("id");
        const id = ids.at(-1) ?? "";                                    // last-wins parser: the pollution changes semantics
        res.writeHead(200, { "content-type": "text/html" }).end(item(id === "1" ? "1" : id));
      },
    });
    const out = await tmpOut("hpp-");
    const r = await runCommand("hpp-probe", [`${srv.url}/product?id=1`, out], { params: "id" });
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as Out;
    expect(j.probed).toBe(5);                                           // 1 param × 5 strategies
    expect(j.findings).toBeGreaterThanOrEqual(1);
    expect(j.detail.some((f) => f.strategy === "duplicate" && f.param === "id")).toBe(true);
  });

  it("login wall that echoes the full query into the form → marker 'reflected' is NOT a finding, exit 1", async () => {
    const srv = await server({
      "*": (h, res) => res.writeHead(200, { "content-type": "text/html" }).end(LOGIN(h.query)),
    });
    const out = await tmpOut("hpp2-");
    const r = await runCommand("hpp-probe", [`${srv.url}/product?id=1`, out], { params: "id" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as Out).findings).toBe(0);
  });

  it("WAF blocks the array-cast strategy (403 block page, different status + body) → not a finding, exit 1", async () => {
    const srv = await server({
      "GET /product": (h, res) => {
        if (/\[\]=/.test(h.query)) { res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Sorry, you have been blocked</h1><p>cf-ray: 9f2a11</p></body></html>"); return; }
        res.writeHead(200, { "content-type": "text/html" }).end(item("1"));
      },
    });
    const out = await tmpOut("hpp3-");
    const r = await runCommand("hpp-probe", [`${srv.url}/product?id=1`, out], { params: "id" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as Out).findings).toBe(0);
  });

  it("baseline itself is a soft-404 page and every strategy returns the same soft-404 → no finding, exit 1", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(NOT_FOUND) });
    const out = await tmpOut("hpp4-");
    const r = await runCommand("hpp-probe", [`${srv.url}/product?id=1`, out], { params: "id" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as Out).findings).toBe(0);
  });

  it("usage: missing args → exit 2", async () => {
    const r = await runCommand("hpp-probe", [], {});
    expect(r.code).toBe(2);
  });
});
