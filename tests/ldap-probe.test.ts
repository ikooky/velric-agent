import { describe, it, expect, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer, type RouteHandler } from "./helpers.js";

// ldap-probe: the row-count divergence (filter widening) and the LDAP error signature stay
// module-local; whether a 2xx is real content is decided by core/verdict. Output shape frozen.
const page = (inner: string): string => `<html><head><title>Directory</title></head><body><nav>${"Home People Groups Org Chart Support ".repeat(6)}</nav>${inner}<footer>© Acme Corp. All rights reserved. Address: 12 Harbour Road, Floor 3.</footer></body></html>`;
const LOGIN = page(`<h1>Sign in</h1><p>Please enter your credentials to continue.</p><form><input name="username"><input name="password" type="password"></form>`);
const people = (n: number): string => JSON.stringify({ entries: Array.from({ length: n }, (_, i) => ({ uid: `person${i + 1}`, cn: `Person ${i + 1}`, mail: `person${i + 1}@example.test` })) });

const started: MockServer[] = [];
const server = async (routes: Record<string, RouteHandler>): Promise<MockServer> => { const s = await mockServer(routes); started.push(s); return s; };
afterAll(async () => { for (const s of started.splice(0)) await s.close(); });

type Out = { probed: number; confirmed: number; leads: number; detail: { vector: string; payload: string; evidence: string }[] };

describe("ldap-probe", () => {
  it("wildcard widens the filter: 1 row → 37 rows → confirmed wildcard/boolean-or; exit 0", async () => {
    const srv = await server({
      "GET /api/people": (h, res) => {
        const uid = new URLSearchParams(h.query).get("uid") ?? "";
        const ct = { "content-type": "application/json" };
        if (uid === "*" || /\(uid=\*\)/.test(uid) || uid.endsWith("*)") || uid.includes("objectClass=*")) { res.writeHead(200, ct).end(people(37)); return; }
        if (/Invalid DN/.test(uid) || /%00/i.test(h.query)) { res.writeHead(400, ct).end(JSON.stringify({ error: "Bad search filter: (uid=alice\\u0000)" })); return; }
        res.writeHead(200, ct).end(people(1));
      },
    });
    const out = await tmpOut("ldap-");
    const r = await runCommand("ldap-probe", [`${srv.url}/api/people?uid=alice`, out], { param: "uid" });
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as Out;
    expect(j.confirmed).toBeGreaterThanOrEqual(2);
    const hitVectors = j.detail.filter((d) => /^row count/.test(d.evidence) || /^empty baseline/.test(d.evidence)).map((d) => d.vector);
    expect(hitVectors).toContain("wildcard");
    expect(hitVectors).toContain("boolean-or");
    expect(j.detail.filter((d) => /LDAP error signature/.test(d.evidence)).length).toBeGreaterThan(0);     // the 400 Bad search filter is a lead
    expect(j.probed).toBe(9);                                                                             // 1 baseline + 8 vectors
  });

  it("login redirect on the directory → no confirmed, exit 1", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(302, { location: "/login" }).end("") });
    const out = await tmpOut("ldap2-");
    const r = await runCommand("ldap-probe", [`${srv.url}/api/people?uid=alice`, out], { param: "uid" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as Out).confirmed).toBe(0);
  });

  it("a 200 login page (HTML) is not a row — no widening", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(LOGIN) });
    const out = await tmpOut("ldap3-");
    const r = await runCommand("ldap-probe", [`${srv.url}/api/people?uid=alice`, out], { param: "uid" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.confirmed).toBe(0);
    expect(j.leads).toBe(0);
  });

  it("empty baseline ({} ) and a 200 denial JSON on the payload — not 'filter widened'", async () => {
    const srv = await server({
      "GET /api/people": (h, res) => {
        const uid = new URLSearchParams(h.query).get("uid") ?? "";
        const ct = { "content-type": "application/json" };
        if (uid === "alice") { res.writeHead(200, ct).end("{}"); return; }
        res.writeHead(200, ct).end(JSON.stringify({ error: "Access denied" }));
      },
    });
    const out = await tmpOut("ldap4-");
    const r = await runCommand("ldap-probe", [`${srv.url}/api/people?uid=alice`, out], { param: "uid" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.confirmed).toBe(0);
    expect(j.leads).toBe(0);
  });

  it("WAF in front → every payload a block page, no confirmed, exit 1", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<html><body><h1>Attention Required! | Cloudflare</h1><p>cf-ray 7abc</p></body></html>") });
    const out = await tmpOut("ldap5-");
    const r = await runCommand("ldap-probe", [`${srv.url}/api/people?uid=alice`, out], { param: "uid" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as Out).confirmed).toBe(0);
  });

  it("usage: missing args → exit 2", async () => {
    const r = await runCommand("ldap-probe", [], {});
    expect(r.code).toBe(2);
  });
});
