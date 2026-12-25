import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer } from "./helpers.js";

// user-enum: dual-baseline oracle through core/baseline; every candidate response is
// screened by core/verdict before its status/similarity is read as evidence.
// Output shape (oracle/rows[].verdict exists|absent|ambiguous) is frozen.
describe("user-enum", () => {
  let srv: MockServer;
  // A login page with enough visible text that judge's shell rule does not fire.
  const loginPage = `<html><body><h1>Sign in to your account</h1><p>Enter your corporate credentials to continue to the dashboard. If you have forgotten your password use the recovery link below and a message will be sent to your registered address.</p><form><input name=user><input name=pass type=password></form></body></html>`;
  beforeAll(async () => {
    srv = await mockServer({
      "POST /login": (h, res) => {
        const user = decodeURIComponent((/user=([^&]*)/.exec(h.body)?.[1] ?? ""));
        if (user === "admin") { res.writeHead(401, { "content-type": "application/json" }).end(JSON.stringify({ error: "invalid password", attemptsLeft: 4 })); return; }
        if (user === "alice") { res.writeHead(401, { "content-type": "application/json" }).end(JSON.stringify({ error: "invalid password", attemptsLeft: 4 })); return; }
        // Unknown users get a visibly different answer (status oracle).
        res.writeHead(404, { "content-type": "application/json" }).end(JSON.stringify({ error: "no such user" }));
      },
      "POST /reset": (h, res) => {
        const user = decodeURIComponent((/user=([^&]*)/.exec(h.body)?.[1] ?? ""));
        if (user === "alice") { res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, message: "reset link sent to your e-mail" })); return; }
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, message: "if the account exists a reset link was sent" }));
      },
      "POST /wall": (h, res) => { const user = decodeURIComponent((/user=([^&]*)/.exec(h.body)?.[1] ?? "")); res.writeHead(200, { "content-type": "text/html" }).end(loginPage.replace("<h1>Sign in to your account</h1>", `<h1>Sign in to your account</h1><p>Welcome back, ${user}. Your session has expired and you must authenticate again before the dashboard can be shown.</p>`)); },
      "POST /blind-reset": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, message: "if the account exists a reset link was sent" })),
      "POST /mid": (h, res) => { const user = decodeURIComponent((/user=([^&]*)/.exec(h.body)?.[1] ?? "")); if (user === "alice") { res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, message: "reset link sent to your e-mail" })); return; } res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, message: "request received" })); },
      "POST /waf": (_h, res) => res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<title>Attention Required! | Cloudflare</title>"),
    });
  });
  afterAll(() => srv.close());

  const rowFor = (r: { json: unknown }, user: string): { verdict: string; evidence: string } => {
    const rows = (r.json as { rows: { user: string; verdict: string; evidence: string }[] }).rows;
    return rows.find((x) => x.user === user)!;
  };

  it("status oracle: known user and sibling answer 401 like the baseline → exists; random → absent; exit 0", async () => {
    const out = await tmpOut("ue-");
    const r = await runCommand("user-enum", [`${srv.url}/login`, out], { mode: "login", "body-template": "user={USER}&pass={PASS}", "known-user": "admin", candidates: "alice,velric-nobody" });
    await rmOut(out);
    expect(r.code).toBe(0);
    expect((r.json as { oracle: boolean }).oracle).toBe(true);
    expect(rowFor(r, "alice").verdict).toBe("exists");
    expect(rowFor(r, "velric-nobody").verdict).toBe("absent");
  });

  it("valid-user message decides even when the status oracle is blind (reset mode, all 200)", async () => {
    const out = await tmpOut("ue2-");
    const r = await runCommand("user-enum", [`${srv.url}/reset`, out], { mode: "reset", "body-template": "user={USER}", "known-user": "alice", candidates: "alice,bob" });
    await rmOut(out);
    expect(r.code).toBe(0);
    expect((r.json as { oracle: boolean }).oracle).toBe(true);
    expect(rowFor(r, "alice").verdict).toBe("exists");
    expect(rowFor(r, "alice").evidence).toBe("valid-user message");
    // bob's neutral answer is unlike the known baseline → the body oracle says absent,
    // and the neutral "if the account exists" wording is NOT read as a valid-user message.
    expect(rowFor(r, "bob").verdict).toBe("absent");
    expect(rowFor(r, "bob").evidence).not.toBe("valid-user message");
  });

  it("anti-enumerating reset endpoint (same neutral message for everyone) → blind, 'if the account exists' is not a valid-user message", async () => {
    const out = await tmpOut("ue2b-");
    const r = await runCommand("user-enum", [`${srv.url}/blind-reset`, out], { mode: "reset", "body-template": "user={USER}", "known-user": "alice", candidates: "alice,bob" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as { oracle: boolean }).oracle).toBe(false);
    expect((r.json as { existing: string[] }).existing).toEqual([]);
    for (const row of (r.json as { rows: { verdict: string }[] }).rows) { expect(row.verdict).toBe("ambiguous"); expect(row.evidence).not.toBe("valid-user message"); }
  });

  it("known baseline carries a valid-user message but the candidate's body is the neutral one → body oracle decides, no 'exists' by status tie", async () => {
    const out = await tmpOut("ue2c-");
    const r = await runCommand("user-enum", [`${srv.url}/mid`, out], { mode: "reset", "body-template": "user={USER}", "known-user": "alice", candidates: "alice,bob" });
    await rmOut(out);
    expect(r.code).toBe(0);
    expect(rowFor(r, "alice").verdict).toBe("exists");
    expect(rowFor(r, "bob").verdict).not.toBe("exists");
    expect((r.json as { existing: string[] }).existing).toEqual(["alice"]);
  });

  it("blind oracle (every candidate answers the same login page, username echoed) → no existing, exit 1", async () => {
    const out = await tmpOut("ue3-");
    const r = await runCommand("user-enum", [`${srv.url}/wall`, out], { mode: "login", "body-template": "user={USER}&pass={PASS}", "known-user": "admin", candidates: "alice,bob" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as { oracle: boolean }).oracle).toBe(false);
    expect((r.json as { existing: string[] }).existing).toEqual([]);
    for (const row of (r.json as { rows: { verdict: string }[] }).rows) expect(row.verdict).toBe("ambiguous");
  });

  it("WAF page in front of the oracle → blind, nothing enumerated, exit 1", async () => {
    const out = await tmpOut("ue4-");
    const r = await runCommand("user-enum", [`${srv.url}/waf`, out], { mode: "login", "body-template": "user={USER}&pass={PASS}", "known-user": "admin", candidates: "alice,bob" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as { oracle: boolean }).oracle).toBe(false);
    expect((r.json as { existing: string[] }).existing).toEqual([]);
    for (const row of (r.json as { rows: { verdict: string }[] }).rows) expect(row.verdict).toBe("ambiguous");
  });

  it("usage → exit 2", async () => {
    const r = await runCommand("user-enum", [`${srv.url}/login`], {});
    expect(r.code).toBe(2);
  });
});
