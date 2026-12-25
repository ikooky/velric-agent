import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer } from "./helpers.js";

// reset-deep: every "was the request accepted" decision goes through core/verdict.
// A 200 that is a login wall / WAF page / soft-404 is not acceptance, and a 3xx
// to the login page is not a successful reset or login (the old `status < 400`
// rule counted both). Output shape (ResetProbe.verdict) is frozen.
describe("reset-deep", () => {
  let srv: MockServer;
  const page = (title: string, extra = ""): string => `<html><body><h1>${title}</h1><p>Your password reset link has been generated and is valid for thirty minutes. Open it on the device you used to request it and choose a new passphrase that you have not used on this account before. If you did not request this change you can safely ignore this message and your password will stay the same.</p>${extra}</body></html>`;
  beforeAll(async () => {
    srv = await mockServer({
      "POST /reset": (h, res) => {
        const email = decodeURIComponent((/email=([^&]*)/.exec(h.body)?.[1] ?? ""));
        if (h.headers["x-forwarded-host"] === "velric-poison.test" || h.headers.host === "velric-poison.test") {
          // Canaries are accepted exactly like the honest request → poison-suspect.
          res.writeHead(202, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, message: "reset queued" })); return;
        }
        if (email.includes("+velric@")) { res.writeHead(202, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, message: "reset queued" })); return; }
        res.writeHead(202, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, message: "reset queued" }));
      },
      "POST /walled": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(page("Sign in to continue", "<form><input name=password></form>")),
      "POST /waf-reset": (_h, res) => res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<title>Attention Required! | Cloudflare</title>"),
      "GET /reset/submit": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(page("Choose a new password", "<script src=\"https://cdn.third-party.test/analytics.js\"></script>")),
      "GET /reset/walled": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(page("Sign in to continue", "<form><input name=password></form>")),
      // Reuse flow: the first reset POST succeeds, the second is rejected (token single-use).
      "POST /reset/submit": (h, res) => {
        const pw = /password=([^&]*)/.exec(h.body)?.[1] ?? "";
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: pw.endsWith("a"), message: pw.endsWith("a") ? "password changed" : "token already used" }));
      },
      "POST /reset/reuse": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true })),
      "POST /login": (h, res) => {
        const pw = decodeURIComponent(/pass=([^&]*)/.exec(h.body)?.[1] ?? "");
        if (pw.endsWith("a")) { res.writeHead(200, { "content-type": "application/json", "set-cookie": "session=abcdefghijklmnop; Path=/" }).end(JSON.stringify({ token: "abcdefghijklmnopqrstuvwxyz", user: "alice" })); return; }
        // Second password never works: the login bounces to the login page.
        res.writeHead(302, { location: "/login" }).end();
      },
      // A login that accepts both new passwords (the reuse really did succeed twice).
      "POST /login-ok": (_h, res) => res.writeHead(200, { "content-type": "application/json", "set-cookie": "session=abcdefghijklmnop; Path=/" }).end(JSON.stringify({ token: "abcdefghijklmnopqrstuvwxyz", user: "alice" })),
      // A login that answers 200 with the login page itself (no session) — not a login.
      "POST /login-wall": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(page("Sign in to continue", "<form><input name=password></form>")),
    });
  });
  afterAll(() => srv.close());

  const probe = (r: { json: unknown }, name: string): { verdict: string; evidence: string } => {
    const p = (r.json as { probes: { name: string; verdict: string; evidence: string }[] }).probes.find((x) => x.name === name);
    if (!p) throw new Error(`no probe ${name}`);
    return p;
  };

  it("host canary accepted like the baseline → poison-suspect (exit 0); alias 2xx → alias-accepted", async () => {
    const out = await tmpOut("rd-");
    const r = await runCommand("reset-deep", [`${srv.url}/reset`, out], { "body-template": "email={EMAIL}", email: "alice@example.test" });
    await rmOut(out);
    expect(r.code).toBe(0);
    expect(probe(r, "host-header-poison").verdict).toBe("poison-suspect");
    expect(probe(r, "host-header-raw").verdict).toBe("poison-suspect");
    expect(probe(r, "email-alias").verdict).toBe("alias-accepted");
    expect((r.json as { baseline: number }).baseline).toBe(202);
  });

  it("endpoint behind a login wall: the wall is not 'accepted' → canaries safe, alias safe, exit 1", async () => {
    const out = await tmpOut("rd2-");
    const r = await runCommand("reset-deep", [`${srv.url}/walled`, out], { "body-template": "email={EMAIL}", email: "alice@example.test" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect(probe(r, "host-header-poison").verdict).toBe("safe");
    expect(probe(r, "host-header-raw").verdict).toBe("safe");
    expect(probe(r, "email-alias").verdict).toBe("safe");
  });

  it("WAF in front: nothing is poison-suspect, exit 1", async () => {
    const out = await tmpOut("rd3-");
    const r = await runCommand("reset-deep", [`${srv.url}/waf-reset`, out], { "body-template": "email={EMAIL}", email: "alice@example.test" });
    await rmOut(out);
    expect(r.code).toBe(1);
    for (const n of ["host-header-poison", "host-header-raw", "email-alias"]) expect(probe(r, n).verdict).toBe("safe");
  });

  it("token reuse: second login bounces to the login page (302) → NOT reusable (probe says safe)", async () => {
    const out = await tmpOut("rd4-");
    const r = await runCommand("reset-deep", [`${srv.url}/reset`, out], { "body-template": "email={EMAIL}", email: "alice@example.test", token: "5f2b8c1e9a7d4e6f8a0b1c2d3e4f5a6b", "submit-url": `${srv.url}/reset/submit?token={TOKEN}`, "login-url": `${srv.url}/login?email={EMAIL}&pass={PASS}` });
    await rmOut(out);
    expect(probe(r, "token-shape").verdict).toBe("safe");
    expect(probe(r, "token-reuse").verdict).toBe("safe");
    expect(probe(r, "token-reuse").evidence).toMatch(/login2 302/);
    expect(probe(r, "referer-leak-surface").verdict).toBe("inconclusive");
    expect((r.json as { refererHosts: string[] }).refererHosts).toEqual(["cdn.third-party.test"]);
  });

  it("genuinely reusable token (both resets + both logins succeed) → reusable, exit 0", async () => {
    const out = await tmpOut("rd5-");
    const r = await runCommand("reset-deep", [`${srv.url}/reset`, out], { "body-template": "email={EMAIL}", email: "alice@example.test", token: "5f2b8c1e9a7d4e6f8a0b1c2d3e4f5a6b", "submit-url": `${srv.url}/reset/reuse?token={TOKEN}`, "login-url": `${srv.url}/login-ok?email={EMAIL}&pass={PASS}` });
    await rmOut(out);
    expect(r.code).toBe(0);
    expect(probe(r, "token-reuse").verdict).toBe("reusable");
    expect(probe(r, "token-reuse").evidence).toMatch(/reset1 200\/login1 200; reset2 200\/login2 200/);
  });

  it("login that answers 200 with the login page is not a successful login → safe", async () => {
    const out = await tmpOut("rd5b-");
    const r = await runCommand("reset-deep", [`${srv.url}/reset`, out], { "body-template": "email={EMAIL}", email: "alice@example.test", token: "5f2b8c1e9a7d4e6f8a0b1c2d3e4f5a6b", "submit-url": `${srv.url}/reset/reuse?token={TOKEN}`, "login-url": `${srv.url}/login-wall?email={EMAIL}&pass={PASS}` });
    await rmOut(out);
    expect(probe(r, "token-reuse").verdict).toBe("safe");
  });

  it("predictable token (uuid-v1) → predictable, exit 0", async () => {
    const out = await tmpOut("rd6-");
    const r = await runCommand("reset-deep", [`${srv.url}/reset`, out], { "body-template": "email={EMAIL}", email: "alice@example.test", token: "5f2b8c1e-9a7d-1e6f-8a0b-1c2d3e4f5a6b" });
    await rmOut(out);
    expect(r.code).toBe(0);
    expect(probe(r, "token-shape").verdict).toBe("predictable");
    expect((r.json as { tokenShape?: string }).tokenShape).toMatch(/uuid-v1/);
  });

  it("token shape: a 32-char random hex whose first 8 chars fall in the epoch range is NOT a timestamp (safe); a short hex timestamp is predictable", async () => {
    const out = await tmpOut("rd7-");
    // 5f2b8c1e = 1598437406 → inside the epoch window; the remaining 24 chars are random.
    const a = await runCommand("reset-deep", [`${srv.url}/reset`, out], { "body-template": "email={EMAIL}", email: "alice@example.test", token: "5f2b8c1e9a7d4e6f8a0b1c2d3e4f5a6b" });
    expect(probe(a, "token-shape").verdict).toBe("safe");
    expect((a.json as { tokenShape?: string }).tokenShape).toMatch(/^hex 32/);
    // A bare 8-hex-char timestamp is a timestamped token.
    const b = await runCommand("reset-deep", [`${srv.url}/reset`, out], { "body-template": "email={EMAIL}", email: "alice@example.test", token: "665f1a2c" });
    expect(probe(b, "token-shape").verdict).toBe("predictable");
    await rmOut(out);
  });

  it("usage → exit 2", async () => {
    const r = await runCommand("reset-deep", [`${srv.url}/reset`, "/tmp/x"], {});
    expect(r.code).toBe(2);
  });
});
