import { describe, it, expect, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer, type RouteHandler } from "./helpers.js";

// proto-pollute: the PPMARK reflection / prototype-key echo + similarity rules stay module-local;
// whether a response is real content (not a login wall, WAF block, validation error echoing input) is
// decided by core/verdict. Output shape frozen.
const page = (inner: string): string => `<html><head><title>Acme Profile</title></head><body><nav>${"Home Profile Settings Support ".repeat(6)}</nav>${inner}<footer>© Acme Corp. All rights reserved. Address: 12 Harbour Road, Floor 3.</footer></body></html>`;
const LOGIN = page(`<h1>Sign in</h1><p>Please enter your credentials to continue.</p><form><input name="username"><input name="password" type="password"></form>`);
const profile = (extra = ""): string => JSON.stringify({ ok: true, profile: { name: "Ada Lovelace", email: "ada@example.test", plan: "team" }, ...JSON.parse(extra || "{}") });

const started: MockServer[] = [];
const server = async (routes: Record<string, RouteHandler>): Promise<MockServer> => { const s = await mockServer(routes); started.push(s); return s; };
afterAll(async () => { for (const s of started.splice(0)) await s.close(); });

type Out = { probed: number; findings: number; detail: { vector: string; payload: string; status: number; evidence: string }[] };

describe("proto-pollute", () => {
  it("server merges __proto__ into the object graph and serialises it back → finding, exit 0", async () => {
    const srv = await server({
      "POST /api/profile": (h, res) => {
        let body: Record<string, unknown> = {};
        try { body = JSON.parse(h.body) as Record<string, unknown>; } catch { /* ignore */ }
        // Vulnerable merge: own keys are copied verbatim into the stored object and echoed back.
        const merged: Record<string, unknown> = { name: "Ada Lovelace", plan: "team", ...Object.fromEntries(Object.entries(body).filter(([k]) => k !== "__proto__")) };
        if ("__proto__" in body) Object.assign(merged, (body["__proto__"] as Record<string, unknown>) ?? {});
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, profile: merged }));
      },
    });
    const out = await tmpOut("proto-");
    const r = await runCommand("proto-pollute", [`${srv.url}/api/profile`, out], { "body-template": '{"name":"Ada Lovelace"}' });
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as Out;
    expect(j.probed).toBe(5);
    expect(j.findings).toBeGreaterThanOrEqual(1);
    expect(j.detail.some((d) => d.vector === "json.__proto__.direct" && /reflected/.test(d.evidence))).toBe(true);
  });

  it("a 400 validation error that echoes the unknown field name is not pollution, exit 1", async () => {
    const srv = await server({
      "POST /api/profile": (h, res) => {
        const body = JSON.parse(h.body) as Record<string, unknown>;
        const unknown = Object.keys(body).filter((k) => !["name", "plan"].includes(k));
        if (unknown.length) { res.writeHead(400, { "content-type": "application/json" }).end(JSON.stringify({ error: "validation failed", unknownFields: unknown, received: body })); return; }
        res.writeHead(200, { "content-type": "application/json" }).end(profile());
      },
    });
    const out = await tmpOut("proto2-");
    const r = await runCommand("proto-pollute", [`${srv.url}/api/profile`, out], { "body-template": '{"name":"Ada Lovelace"}' });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.findings).toBe(0);
  });

  it("login wall on every POST → no findings, exit 1", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(LOGIN) });
    const out = await tmpOut("proto3-");
    const r = await runCommand("proto-pollute", [`${srv.url}/api/profile`, out], {});
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as Out).findings).toBe(0);
  });

  it("WAF blocks the JSON body → no findings, exit 1", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Sorry, you have been blocked</h1><p>The request was blocked by a security rule. prototype-based payloads are not permitted. cf-ray: 1a2b3c</p></body></html>") });
    const out = await tmpOut("proto4-");
    const r = await runCommand("proto-pollute", [`${srv.url}/api/profile`, out], {});
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as Out).findings).toBe(0);
  });

  it("usage: missing args → exit 2", async () => {
    const r = await runCommand("proto-pollute", [], {});
    expect(r.code).toBe(2);
  });
});
