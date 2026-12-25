import { describe, it, expect } from "vitest";
import { writeFile, readFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { mockServer, runCommand, tmpOut, rmOut } from "./helpers.js";

// mass-assign: recorded-write replay with injected fields. The body-field differential (exact echo,
// status/sha change) stays the module's; whether a response is an ANSWER at all is core/verdict's.
type Outcome = { exchangeId: string; field: string; verdict: string; outcome: string; note: string };
const outcomes = (r: { json: unknown }): Outcome[] => (r.json as { outcomes: Outcome[] }).outcomes;
const by = (r: { json: unknown }): Record<string, Outcome> => Object.fromEntries(outcomes(r).map((o) => [o.field, o]));

/** A record root with one recorded PATCH carrying a JSON body (blob-addressed like the recorder). */
const recordRoot = async (url: string, body: string): Promise<string> => {
  const root = await tmpOut("ma-rec-");
  const hash = createHash("sha256").update(body).digest("hex");
  await mkdir(join(root, "blobs", hash.slice(0, 2)), { recursive: true });
  await writeFile(join(root, "blobs", hash.slice(0, 2), `${hash}.bin`), body);
  await writeFile(join(root, "traffic.ndjson"), `${JSON.stringify({ id: "ex-1", method: "PATCH", url, status: 200, reqHeaders: { "content-type": "application/json", cookie: "sid=lowpriv" }, reqBodyHash: hash })}\n`);
  return root;
};

describe("mass-assign", () => {
  const BASE = JSON.stringify({ id: 7, name: "Ana", email: "ana@corp.example", plan: "free", role: "member" });

  it("injected role echoed exactly → reflected (lead); plan accepted with a changed body → accepted-changed; exit 0 needs a sink", async () => {
    const srv = await mockServer({
      "PATCH /api/users/me": (h, res) => {
        const b = JSON.parse(h.body) as Record<string, unknown>;
        const stored: Record<string, unknown> = { id: 7, name: "Ana", email: "ana@corp.example", plan: "free", role: "member", updatedAt: Date.now() };
        // role / isAdmin are stored AND echoed; plan is stored (server-side effect, response differs by revision) but never echoed.
        if ("role" in b || "isAdmin" in b) for (const k of ["role", "isAdmin"]) if (k in b) stored[k] = b[k];
        if ("plan" in b) stored.revision = Number(stored.revision ?? 0) + 1;
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify(stored));
      },
    });
    const rec = await recordRoot(`${srv.url}/api/users/me`, JSON.stringify({ name: "Ana", email: "ana@corp.example" }));
    const out = await tmpOut("ma-");
    const r = await runCommand("mass-assign", [rec, out], { apply: true, fields: "role,plan,isAdmin" });
    const art = JSON.parse(await readFile(join(out, "mass_assign.json"), "utf8")) as { outcomes: Outcome[]; leads: Outcome[]; sinks: Outcome[] };
    await rmOut(out); await rmOut(rec); await srv.close();
    expect(r.code).toBe(1); // leads only, no independently verified sink
    const o = by(r);
    expect(o["role"]?.verdict).toBe("reflected");
    expect(o["role"]?.outcome).toBe("lead");
    expect(o["plan"]?.verdict).toBe("accepted-changed");
    expect(o["plan"]?.outcome).toBe("lead");
    expect(o["isAdmin"]?.verdict).toBe("reflected"); // true is echoed exactly
    expect(outcomes(r).length).toBe(3);
    expect(art.leads.length).toBe(3);
    expect(art.sinks.length).toBe(0);
  });

  it("200 login page after the injected write is NOT accepted-changed / reflected (judge: login-page) → error, unproven", async () => {
    const srv = await mockServer({
      "PATCH /api/users/me": (h, res) => {
        if ((JSON.parse(h.body) as Record<string, unknown>).role !== undefined) return res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Your session has expired. Please log in with your corporate account to continue to the account settings page.</p></body></html>");
        res.writeHead(200, { "content-type": "application/json" }).end(BASE);
      },
    });
    const rec = await recordRoot(`${srv.url}/api/users/me`, JSON.stringify({ name: "Ana", email: "ana@corp.example" }));
    const out = await tmpOut("ma2-");
    const r = await runCommand("mass-assign", [rec, out], { apply: true, fields: "role" });
    await rmOut(out); await rmOut(rec); await srv.close();
    const o = by(r);
    expect(o["role"]?.verdict).toBe("error");
    expect(o["role"]?.outcome).toBe("unproven");
    expect(r.code).toBe(1);
  });

  it("200 SPA shell after the injected write is not a lead (judge: shell-page)", async () => {
    const srv = await mockServer({
      "PATCH /api/users/me": (h, res) => {
        if ((JSON.parse(h.body) as Record<string, unknown>).plan !== undefined) return res.writeHead(200, { "content-type": "text/html" }).end("<html><body><div id=\"root\"></div><script src=\"/app.js\"></script></body></html>");
        res.writeHead(200, { "content-type": "application/json" }).end(BASE);
      },
    });
    const rec = await recordRoot(`${srv.url}/api/users/me`, JSON.stringify({ name: "Ana", email: "ana@corp.example" }));
    const out = await tmpOut("ma3-");
    const r = await runCommand("mass-assign", [rec, out], { apply: true, fields: "plan" });
    await rmOut(out); await rmOut(rec); await srv.close();
    expect(by(r)["plan"]?.verdict).toBe("error");
    expect(((r.json as { sinks: unknown[] }).sinks)).toEqual([]);
  });

  it("422 field rejection → rejected, unproven", async () => {
    const srv = await mockServer({
      "PATCH /api/users/me": (h, res) => {
        if ((JSON.parse(h.body) as Record<string, unknown>).role !== undefined) return res.writeHead(422, { "content-type": "application/json" }).end('{"error":"unknown field role"}');
        res.writeHead(200, { "content-type": "application/json" }).end(BASE);
      },
    });
    const rec = await recordRoot(`${srv.url}/api/users/me`, JSON.stringify({ name: "Ana", email: "ana@corp.example" }));
    const out = await tmpOut("ma4-");
    const r = await runCommand("mass-assign", [rec, out], { apply: true, fields: "role" });
    await rmOut(out); await rmOut(rec); await srv.close();
    expect(by(r)["role"]?.verdict).toBe("rejected");
    expect(r.code).toBe(1);
  });

  it("baseline replay that answers a login page (expired session) → sample skipped, nothing injected", async () => {
    let hits = 0;
    const srv = await mockServer({ "PATCH /api/users/me": (_h, res) => { hits++; res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Please log in with your corporate account to continue to the account settings page.</p></body></html>"); } });
    const rec = await recordRoot(`${srv.url}/api/users/me`, JSON.stringify({ name: "Ana" }));
    const out = await tmpOut("ma5-");
    const r = await runCommand("mass-assign", [rec, out], { apply: true, fields: "role" });
    await rmOut(out); await rmOut(rec); await srv.close();
    expect((r.json as { probed: number }).probed).toBe(1); // the baseline replay counts as probed…
    expect(hits).toBe(1); // …but it was the ONLY request: no injected write was sent against a dead session
    expect(outcomes(r)).toEqual([]);
    expect(r.code).toBe(1);
  });

  it("without --apply nothing is sent: dry-run verdicts only", async () => {
    let hits = 0;
    const srv = await mockServer({ "PATCH /api/users/me": (_h, res) => { hits++; res.writeHead(200).end(BASE); } });
    const rec = await recordRoot(`${srv.url}/api/users/me`, JSON.stringify({ name: "Ana" }));
    const out = await tmpOut("ma6-");
    const r = await runCommand("mass-assign", [rec, out], { fields: "role,plan" });
    await rmOut(out); await rmOut(rec); await srv.close();
    expect(hits).toBe(0);
    expect(outcomes(r).every((o) => o.verdict === "dry-run")).toBe(true);
    expect(outcomes(r).length).toBe(2);
    expect(r.code).toBe(1);
  });

  it("usage error → exit 2", async () => {
    const r = await runCommand("mass-assign", ["x"], {});
    expect(r.code).toBe(2);
  });
});
