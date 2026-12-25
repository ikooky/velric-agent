import { describe, it, expect, afterAll } from "vitest";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { mockServer, runCommand, tmpOut, rmOut, respond, type MockServer } from "./helpers.js";

// entitlement-bypass: the four-probe paywall test. Plan-key discovery, the claim-header matrix and the
// anon-vs-authenticated payload similarity stay module rules; "is this 2xx the premium resource" is
// core/verdict's. Output shape ({plan, exploitable, verdicts[{name,status,bytes,similarToBaseline,verdict,evidence}]}) is frozen.
type Probe = { name: string; status: number; verdict: string; evidence: string; similarToBaseline: number };
const probes = (r: { json: unknown }): Record<string, Probe> => Object.fromEntries(((r.json as { verdicts: Probe[] }).verdicts).map((v) => [v.name, v]));

const ACCT = JSON.stringify({ id: 11, name: "Dana", email: "dana@corp.example", plan: "free", seats: 1, renewal: "2027-01-01" });
const EXPORT = JSON.stringify({ rows: [{ region: "north", units: 312, revenue: 9182.4 }, { region: "south", units: 287, revenue: 8201.15 }, { region: "west", units: 401, revenue: 12044.9 }], generatedAt: "2026-12-25T08:00:00Z" });
const EXPORT_ANON = JSON.stringify({ rows: [{ region: "north", units: 312, revenue: 9182.4 }, { region: "south", units: 287, revenue: 8201.15 }, { region: "west", units: 401, revenue: 12044.9 }], generatedAt: "2026-12-25T08:00:00Z" });
const PAYWALL_PAGE = `<html><body><header>Acme Analytics — Export report</header><main><h1>Upgrade to Pro to unlock CSV exports</h1><p>Your free plan includes dashboard views and 30 days of history. Exporting this report as CSV, scheduling delivery and sharing with your team are part of the Pro plan. Start your 14-day free trial to continue.</p><ul><li>Unlimited exports</li><li>Scheduled reports</li><li>Team workspaces</li></ul><a href="/pricing">See plans</a></main></body></html>`;

describe("entitlement-bypass", () => {
  const servers: MockServer[] = [];
  afterAll(async () => { for (const s of servers) await s.close(); });
  const mk = async (routes: Parameters<typeof mockServer>[0]): Promise<MockServer> => { const s = await mockServer(routes); servers.push(s); return s; };
  const acct: Parameters<typeof mockServer>[0][string] = (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(ACCT);

  it("server-enforced: anon and free get the paywall/402, backend blocks → server-enforced, exit 1", async () => {
    const srv = await mk({
      "GET /api/account": acct,
      "GET /api/export": (h, res) => {
        if (h.headers.cookie?.includes("sid=free")) return res.writeHead(402, { "content-type": "application/json" }).end('{"error":"plan_upgrade_required","required":"pro","current":"free"}');
        res.writeHead(401, { "content-type": "application/json" }).end('{"error":"authentication_required"}');
      },
    });
    const out = await tmpOut("ent-");
    const r = await runCommand("entitlement-bypass", [`${srv.url}/api/export`, `${srv.url}/api/account`, out], { cookie: "sid=free" });
    const art = JSON.parse(await readFile(join(out, "entitlement_bypass.json"), "utf8")) as { gate: string; exploitable: boolean };
    await rmOut(out);
    expect(r.code).toBe(1);
    const p = probes(r);
    expect((r.json as { plan: string }).plan).toBe("free");
    expect(p["anonymous-access"]?.verdict).toBe("informational");
    expect(p["free-account-access"]?.verdict).toBe("informational");
    expect(p["plan-claim-forgery"]?.verdict).toBe("informational");
    expect(art.gate).toBe("server-enforced");
    expect(art.exploitable).toBe(false);
  });

  it("no-server-gate: anon is served the same export as the free account → no-server-gate + client-side-only, exit 0", async () => {
    const srv = await mk({
      "GET /api/account": acct,
      "GET /api/export": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(EXPORT),
    });
    const out = await tmpOut("ent2-");
    const r = await runCommand("entitlement-bypass", [`${srv.url}/api/export`, `${srv.url}/api/account`, out], { cookie: "sid=free" });
    const art = JSON.parse(await readFile(join(out, "entitlement_bypass.json"), "utf8")) as { gate: string };
    await rmOut(out);
    expect(r.code).toBe(0);
    const p = probes(r);
    expect(p["anonymous-access"]?.verdict).toBe("no-server-gate");
    expect(p["free-account-access"]?.verdict).toBe("no-server-gate");
    expect(p["payload-identical-anon-vs-auth"]?.similarToBaseline).toBe(1);
    expect(p["payload-identical-anon-vs-auth"]?.evidence).toContain("UI-only");
    expect(art.gate).toBe("client-side-only");
  });

  it("claim-forgery: x-plan:pro unlocks a different payload → claim-forgery-accepted, exit 0", async () => {
    const srv = await mk({
      "GET /api/account": acct,
      "GET /api/export": (h, res) => {
        if (h.headers["x-plan"] === "pro") return res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ rows: [{ region: "north", units: 312, revenue: 9182.4 }, { region: "south", units: 287, revenue: 8201.15 }], pro: true, watermark: false }));
        res.writeHead(402).end('{"error":"plan_upgrade_required"}');
      },
    });
    const out = await tmpOut("ent3-");
    const r = await runCommand("entitlement-bypass", [`${srv.url}/api/export`, `${srv.url}/api/account`, out], { cookie: "sid=free" });
    await rmOut(out);
    expect(r.code).toBe(0);
    const p = probes(r);
    expect(p["plan-claim-forgery"]?.verdict).toBe("claim-forgery-accepted");
    expect(p["plan-claim-forgery"]?.evidence).toContain("x-plan: pro");
  });

  it("anon 302 → /login is a login redirect, not 'no-server-gate' on a 2xx-only check; evidence names the redirect", async () => {
    const srv = await mk({
      "GET /api/account": acct,
      "GET /api/export": (h, res) => {
        if (h.headers.cookie?.includes("sid=free")) return res.writeHead(402).end('{"error":"plan_upgrade_required"}');
        res.writeHead(302, { location: "/login?next=%2Fapi%2Fexport" }).end();
      },
    });
    const out = await tmpOut("ent4-");
    const r = await runCommand("entitlement-bypass", [`${srv.url}/api/export`, `${srv.url}/api/account`, out], { cookie: "sid=free" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const p = probes(r);
    expect(p["anonymous-access"]?.verdict).toBe("informational");
    expect(p["anonymous-access"]?.status).toBe(302);
    expect(p["anonymous-access"]?.evidence).toMatch(/login-redirect|\/login/);
  });

  it("anon 200 SPA shell is not the premium resource: informational, never no-server-gate", async () => {
    const srv = await mk({
      "GET /api/account": acct,
      "GET /api/export": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end('<!doctype html><html><head><title>Acme</title></head><body><div id="root"></div><script src="/static/app.9f3c.js"></script></body></html>'),
    });
    const out = await tmpOut("ent5-");
    const r = await runCommand("entitlement-bypass", [`${srv.url}/api/export`, `${srv.url}/api/account`, out], { cookie: "sid=free" });
    const art = JSON.parse(await readFile(join(out, "entitlement_bypass.json"), "utf8")) as { gate: string; exploitable: boolean };
    await rmOut(out);
    expect(r.code).toBe(1);
    const p = probes(r);
    expect(p["anonymous-access"]?.verdict).toBe("informational");
    expect(p["anonymous-access"]?.evidence).toMatch(/shell/);
    expect(art.exploitable).toBe(false);
  });

  it("anon 200 denial JSON ({\"error\":\"forbidden\"}) is deniedish-200, not no-server-gate", async () => {
    const srv = await mk({
      "GET /api/account": acct,
      "GET /api/export": (h, res) => {
        if (h.headers.cookie?.includes("sid=free")) return res.writeHead(402).end('{"error":"plan_upgrade_required"}');
        res.writeHead(200, { "content-type": "application/json" }).end('{"error":"forbidden","message":"exports require an authenticated pro subscription"}');
      },
    });
    const out = await tmpOut("ent6-");
    const r = await runCommand("entitlement-bypass", [`${srv.url}/api/export`, `${srv.url}/api/account`, out], { cookie: "sid=free" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const p = probes(r);
    expect(p["anonymous-access"]?.verdict).toBe("informational");
    expect(p["anonymous-access"]?.evidence).toMatch(/deniedish|denial/);
  });

  it("free account's 'premium' answer that is really a 200 login page is not free-account-access", async () => {
    const srv = await mk({
      "GET /api/account": acct,
      "GET /api/export": (h, res) => {
        if (h.headers.cookie?.includes("sid=free")) return res.writeHead(200, { "content-type": "text/html" }).end('<html><body><h1>Sign in</h1><p>Your session expired. Please log in again with your corporate identity provider to reach the export console. If you cannot sign in, contact the IT service desk.</p></body></html>');
        res.writeHead(401).end("unauthorized");
      },
    });
    const out = await tmpOut("ent7-");
    const r = await runCommand("entitlement-bypass", [`${srv.url}/api/export`, `${srv.url}/api/account`, out], { cookie: "sid=free" });
    const art = JSON.parse(await readFile(join(out, "entitlement_bypass.json"), "utf8")) as { gate: string; exploitable: boolean };
    await rmOut(out);
    expect(r.code).toBe(1);
    const p = probes(r);
    expect(p["free-account-access"]?.verdict).toBe("informational");
    expect(p["free-account-access"]?.evidence).toMatch(/login-page/);
    expect(art.gate).toBe("server-enforced");
  });

  it("WAF in front (403 cloudflare) blocks every probe: nothing is served, exit 1", async () => {
    const srv = await mk({
      "*": (_h, res) => res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Attention Required! | Cloudflare</h1><p>The Cloudflare team has flagged this request as potentially malicious. cf-ray: 8a1b2c3d4e5f-LHR</p></body></html>"),
    });
    const out = await tmpOut("ent8-");
    const r = await runCommand("entitlement-bypass", [`${srv.url}/api/export`, `${srv.url}/api/account`, out], { cookie: "sid=free" });
    const art = JSON.parse(await readFile(join(out, "entitlement_bypass.json"), "utf8")) as { gate: string; exploitable: boolean };
    await rmOut(out);
    expect(r.code).toBe(1);
    const p = probes(r);
    for (const name of ["anonymous-access", "free-account-access", "plan-claim-forgery"]) expect(p[name]?.verdict).toBe("informational");
    expect(p["anonymous-access"]?.evidence).toMatch(/waf|cloudflare/i);
    expect(art.exploitable).toBe(false);
  });

  it("claim forgery that lands on a login page / WAF page is not 'payload deviates from baseline'", async () => {
    const srv = await mk({
      "GET /api/account": acct,
      "GET /api/export": (h, res) => {
        if (h.headers["x-plan"] === "pro") return res.writeHead(200, { "content-type": "text/html" }).end('<html><body><h1>Sign in</h1><p>Unknown plan header; please log in again to continue to the export console with your corporate account.</p></body></html>');
        res.writeHead(402, { "content-type": "application/json" }).end('{"error":"plan_upgrade_required"}');
      },
    });
    const out = await tmpOut("ent9-");
    const r = await runCommand("entitlement-bypass", [`${srv.url}/api/export`, `${srv.url}/api/account`, out], { cookie: "sid=free" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const p = probes(r);
    expect(p["plan-claim-forgery"]?.verdict).toBe("informational");
  });

  it("teaser paywall: anon gets a real 200 'upgrade' page, free account gets the data → teaser-paywall, exit 0", async () => {
    const srv = await mk({
      "GET /api/account": acct,
      "GET /api/export": (h, res) => {
        if (h.headers.cookie?.includes("sid=free")) return res.writeHead(200, { "content-type": "application/json" }).end(EXPORT);
        res.writeHead(200, { "content-type": "text/html" }).end(PAYWALL_PAGE);
      },
    });
    const out = await tmpOut("ent10-");
    const r = await runCommand("entitlement-bypass", [`${srv.url}/api/export`, `${srv.url}/api/account`, out], { cookie: "sid=free" });
    const art = JSON.parse(await readFile(join(out, "entitlement_bypass.json"), "utf8")) as { gate: string };
    await rmOut(out);
    expect(r.code).toBe(0);
    const p = probes(r);
    expect(p["free-account-access"]?.verdict).toBe("free-account-access");
    expect(p["anonymous-access"]?.verdict).toBe("informational"); // the upgrade page is not the resource
    expect(p["anonymous-access"]?.evidence).toMatch(/teaser/);
    expect(art.gate).toBe("teaser-paywall");
  });

  it("free account served a payload that anon is denied → free-account-access (plan leaks to free tier), exit 0", async () => {
    const srv = await mk({
      "GET /api/account": acct,
      "GET /api/export": (h, res) => {
        if (h.headers.cookie?.includes("sid=free")) return res.writeHead(200, { "content-type": "application/json" }).end(EXPORT_ANON);
        res.writeHead(401, { "content-type": "application/json" }).end('{"error":"authentication_required"}');
      },
    });
    const out = await tmpOut("ent11-");
    const r = await runCommand("entitlement-bypass", [`${srv.url}/api/export`, `${srv.url}/api/account`, out], { cookie: "sid=free" });
    const art = JSON.parse(await readFile(join(out, "entitlement_bypass.json"), "utf8")) as { gate: string };
    await rmOut(out);
    expect(r.code).toBe(0);
    const p = probes(r);
    expect(p["free-account-access"]?.verdict).toBe("free-account-access");
    expect(art.gate).toBe("free-account-access");
  });

  it("usage: missing positional → exit 2", async () => {
    const r = await runCommand("entitlement-bypass", ["http://x.test/api/export"], {});
    expect(r.code).toBe(2);
    expect(r.json).toBeUndefined();
  });
});
