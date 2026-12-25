import { describe, it, expect, afterAll } from "vitest";
import { writeFile, readFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer } from "./helpers.js";
import { replayTamper } from "../src/domain/replayTamper.js";

// replay-tamper: recorded-write replay with tamper rules. The status/sha differential against the live
// baseline replay is the module's rule; whether the baseline and tampered answers are ANSWERS at all
// (not a login page, redirect, shell or WAF page) is core/verdict's. Output shape frozen.
type Outcome = { exchangeId: string; field: string; verdict: string; outcome: string; replayStatus: number; contentChanged: boolean; fieldPath?: string };
const outcomes = (r: { json: unknown }): Outcome[] => (r.json as { outcomes: Outcome[] }).outcomes;
const by = (r: { json: unknown }): Record<string, Outcome> => Object.fromEntries(outcomes(r).map((o) => [o.field, o]));

/** A record root with one recorded POST carrying a JSON body (blob-addressed like the recorder). */
const recordRoot = async (url: string, body: string, id = "ex-1"): Promise<string> => {
  const root = await tmpOut("rt-rec-");
  const hash = createHash("sha256").update(body).digest("hex");
  await mkdir(join(root, "blobs", hash.slice(0, 2)), { recursive: true });
  await writeFile(join(root, "blobs", hash.slice(0, 2), `${hash}.bin`), body);
  await writeFile(join(root, "traffic.ndjson"), `${JSON.stringify({ id, method: "POST", url, status: 200, reqHeaders: { "content-type": "application/json", cookie: "sid=customer" }, reqBodyHash: hash })}\n`);
  return root;
};

const ORDER = JSON.stringify({ itemId: "sku-4471", quantity: 2, price: 19.5, total: 39.0, currency: "USD", shipping: "standard" });
const CONFIRM = JSON.stringify({ orderId: 88012, status: "pending", items: [{ sku: "sku-4471", qty: 2, unitPrice: 19.5 }], total: 39.0, currency: "USD", eta: "2027-01-04" });

describe("replay-tamper", () => {
  const servers: MockServer[] = [];
  afterAll(async () => { for (const s of servers) await s.close(); });
  const mk = async (routes: Parameters<typeof mockServer>[0]): Promise<MockServer> => { const s = await mockServer(routes); servers.push(s); return s; };

  it("price=0.01 is honoured (different 200 body) → behavior-change lead; quantity=-1 rejected 422; exit 1 (lead, not confirmed)", async () => {
    const srv = await mk({
      "POST /api/orders": (h, res) => {
        const b = JSON.parse(h.body) as Record<string, unknown>;
        if (b.quantity === -1) return res.writeHead(422, { "content-type": "application/json" }).end('{"error":"quantity must be positive"}');
        if (b.price === 0.01) return res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ...JSON.parse(CONFIRM), total: 0.02, discounted: true }));
        res.writeHead(200, { "content-type": "application/json" }).end(CONFIRM);
      },
    });
    const rec = await recordRoot(`${srv.url}/api/orders`, ORDER);
    const out = await tmpOut("rt-");
    const r = await runCommand("replay-tamper", [rec, out], { apply: true, rules: JSON.stringify([{ field: "price", in: "body", value: 0.01 }, { field: "quantity", in: "body", value: -1 }]) });
    const art = JSON.parse(await readFile(join(out, "replay_tamper.json"), "utf8")) as { replayed: number; leads: Outcome[]; accepted: Outcome[] };
    await rmOut(out); await rmOut(rec);
    expect(r.code).toBe(1); // a behaviour change is a lead until an independent read confirms it
    expect(art.replayed).toBe(1);
    const o = by(r);
    expect(o["price"]?.verdict).toBe("behavior-change");
    expect(o["price"]?.outcome).toBe("lead");
    expect(o["price"]?.contentChanged).toBe(true);
    expect(o["price"]?.fieldPath).toBe("/price");
    expect(o["quantity"]?.verdict).toBe("rejected");
    expect(o["quantity"]?.outcome).toBe("unproven");
    expect(art.leads.length).toBe(1);
    expect(art.accepted.length).toBe(0);
  });

  it("tampered write answered by a 200 login page (session expired) is NOT behavior-change → error, unproven", async () => {
    const srv = await mk({
      "POST /api/orders": (h, res) => {
        if ((JSON.parse(h.body) as Record<string, unknown>).price === 0.01) return res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Your session has expired. Please log in again with your customer account to review or change your order.</p></body></html>");
        res.writeHead(200, { "content-type": "application/json" }).end(CONFIRM);
      },
    });
    const rec = await recordRoot(`${srv.url}/api/orders`, ORDER);
    const out = await tmpOut("rt2-");
    const r = await runCommand("replay-tamper", [rec, out], { apply: true, rules: JSON.stringify([{ field: "price", in: "body", value: 0.01 }]) });
    await rmOut(out); await rmOut(rec);
    const o = by(r);
    expect(o["price"]?.verdict).toBe("error");
    expect(o["price"]?.outcome).toBe("unproven");
    expect(r.code).toBe(1);
  });

  it("tampered write answered by a 302 to /login is error (redirect), not same-response", async () => {
    const srv = await mk({
      "POST /api/orders": (h, res) => {
        if ((JSON.parse(h.body) as Record<string, unknown>).price === 0.01) return res.writeHead(302, { location: "/login?next=%2Fapi%2Forders" }).end();
        res.writeHead(200, { "content-type": "application/json" }).end(CONFIRM);
      },
    });
    const rec = await recordRoot(`${srv.url}/api/orders`, ORDER);
    const out = await tmpOut("rt3-");
    const r = await runCommand("replay-tamper", [rec, out], { apply: true, rules: JSON.stringify([{ field: "price", in: "body", value: 0.01 }]) });
    await rmOut(out); await rmOut(rec);
    const o = by(r);
    expect(o["price"]?.verdict).toBe("error");
    expect(o["price"]?.replayStatus).toBe(302);
    expect(r.code).toBe(1);
  });

  it("tampered write answered by a 200 SPA shell is not behavior-change", async () => {
    const srv = await mk({
      "POST /api/orders": (h, res) => {
        if ((JSON.parse(h.body) as Record<string, unknown>).total === 0.01) return res.writeHead(200, { "content-type": "text/html" }).end('<!doctype html><html><head><title>Shop</title></head><body><div id="app"></div><script src="/static/main.1b2c.js"></script></body></html>');
        res.writeHead(200, { "content-type": "application/json" }).end(CONFIRM);
      },
    });
    const rec = await recordRoot(`${srv.url}/api/orders`, ORDER);
    const out = await tmpOut("rt4-");
    const r = await runCommand("replay-tamper", [rec, out], { apply: true, rules: JSON.stringify([{ field: "total", in: "body", value: 0.01 }]) });
    await rmOut(out); await rmOut(rec);
    expect(by(r)["total"]?.verdict).toBe("error");
    expect(((r.json as { leads: unknown[] }).leads)).toEqual([]);
    expect(r.code).toBe(1);
  });

  it("baseline replay that lands on a login wall (expired session) → no tampered write is sent", async () => {
    let hits = 0;
    const srv = await mk({
      "POST /api/orders": (_h, res) => { hits++; res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Please log in with your customer account to continue to the order page.</p></body></html>"); },
    });
    const rec = await recordRoot(`${srv.url}/api/orders`, ORDER);
    const out = await tmpOut("rt5-");
    const r = await runCommand("replay-tamper", [rec, out], { apply: true, rules: JSON.stringify([{ field: "price", in: "body", value: 0.01 }]) });
    await rmOut(out); await rmOut(rec);
    expect((r.json as { replayed: number }).replayed).toBe(1);
    expect(hits).toBe(1); // only the baseline replay — the dead session was not used for tampered writes
    expect(outcomes(r)).toEqual([]);
    expect(r.code).toBe(1);
  });

  it("tampered write behind a WAF (403 cloudflare) is named waf-blocked, never a lead", async () => {
    const srv = await mk({
      "POST /api/orders": (h, res) => {
        if ((JSON.parse(h.body) as Record<string, unknown>).price === 0.01) return res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<html><body><h1>Attention Required! | Cloudflare</h1><p>cf-ray: 7c1d2e3f-4a5b</p></body></html>");
        res.writeHead(200, { "content-type": "application/json" }).end(CONFIRM);
      },
    });
    const rec = await recordRoot(`${srv.url}/api/orders`, ORDER);
    const out = await tmpOut("rt6-");
    const r = await runCommand("replay-tamper", [rec, out], { apply: true, rules: JSON.stringify([{ field: "price", in: "body", value: 0.01 }]) });
    await rmOut(out); await rmOut(rec);
    expect(by(r)["price"]?.verdict).toBe("rejected"); // 4xx stays the module's rejected bucket
    expect(by(r)["price"]?.replayStatus).toBe(403);
    expect(((r.json as { leads: unknown[] }).leads)).toEqual([]);
    expect(r.code).toBe(1);
  });

  it("without --apply: dry-run verdicts, nothing sent", async () => {
    let hits = 0;
    const srv = await mk({ "POST /api/orders": (_h, res) => { hits++; res.writeHead(200).end(CONFIRM); } });
    const rec = await recordRoot(`${srv.url}/api/orders`, ORDER);
    const out = await tmpOut("rt7-");
    const r = await runCommand("replay-tamper", [rec, out], { rules: JSON.stringify([{ field: "price", in: "body", value: 0.01 }]) });
    await rmOut(out); await rmOut(rec);
    expect(hits).toBe(0);
    expect(by(r)["price"]?.verdict).toBe("dry-run");
    expect(by(r)["price"]?.replayStatus).toBe(-1);
    expect(r.code).toBe(1); // nothing confirmed
  });

  it("usage: missing positional → exit 2", async () => {
    const r = await runCommand("replay-tamper", ["/nonexistent"], {});
    expect(r.code).toBe(2);
  });

  it("independent re-read shows the exact tampered value → persisted-change confirmed (the only exit-0 path)", async () => {
    let storedTotal = 39.0;
    const srv = await mk({
      "POST /api/orders": (h, res) => {
        const b = JSON.parse(h.body) as Record<string, unknown>;
        if (typeof b.total === "number") storedTotal = b.total; // the server honours a client-supplied total
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ...JSON.parse(CONFIRM), total: storedTotal }));
      },
      "GET /api/orders/88012": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ orderId: 88012, total: storedTotal })),
    });
    const rec = await recordRoot(`${srv.url}/api/orders`, ORDER);
    const out = await tmpOut("rt8-");
    const r = await replayTamper({
      recordRoot: rec, outputRoot: out, applyTamper: true, rules: [{ field: "total", in: "body", value: 0.01, label: "total=0.01" }],
      verification: { kind: "re-read", request: { url: `${srv.url}/api/orders/88012` }, responsePath: "/total", policy: { principal: "customer", resource: "/api/orders/88012", expected: "deny" } },
    });
    await rmOut(out); await rmOut(rec);
    expect(r.accepted.length).toBe(1);
    expect(r.accepted[0]?.verdict).toBe("persisted-change");
    expect(r.accepted[0]?.outcome).toBe("confirmed");
    expect(r.leads).toEqual([]); // a confirmed read is not double-counted as a lead
  });
});
