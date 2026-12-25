import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer } from "./helpers.js";

// otp-brute: semantic classification (bad-cred / rate-limited / locked / captcha) comes
// from core/verdict classifyResponse; rate math stays. A WAF or login wall is neither
// a wrong-code answer nor evidence of "no throttling". Output shape is frozen.
describe("otp-brute", () => {
  let srv: MockServer;
  let lockHits = 0;
  let rlHits = 0;
  const wall = `<html><body><h1>Sign in</h1><p>Your session has expired. Please enter your credentials again; a one-time verification code will be sent to your registered device after your password is accepted. If you cannot access your device contact the help desk.</p></body></html>`;
  beforeAll(async () => {
    srv = await mockServer({
      "POST /verify": (_h, res) => res.writeHead(401, { "content-type": "application/json" }).end(JSON.stringify({ error: "invalid code" })),
      "POST /verify-empty": (_h, res) => res.writeHead(400).end(),
      "POST /verify-lock": (_h, res) => { lockHits++; if (lockHits > 3) { res.writeHead(429, { "content-type": "application/json" }).end(JSON.stringify({ error: "too many attempts" })); return; } res.writeHead(401, { "content-type": "application/json" }).end(JSON.stringify({ error: "invalid code" })); },
      "POST /verify-captcha": (_h, res) => { lockHits++; if (lockHits > 2) { res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Verify you are human</h1><div class=\"g-recaptcha\"></div><p>Too many verification attempts from this address. Complete the captcha to continue.</p></body></html>"); return; } res.writeHead(401, { "content-type": "application/json" }).end(JSON.stringify({ error: "invalid code" })); },
      "POST /verify-wall": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(wall),
      "POST /verify-waf": (_h, res) => res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<title>Attention Required! | Cloudflare</title>"),
      "POST /verify-rl": (_h, res) => { rlHits++; res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ error: "rate limit exceeded, retry later" })); },
      "GET /rest/2fa/status": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ enabled: true, totpSecret: "JBSWY3DPEHPK3PXP" })),
    });
  });
  afterAll(() => srv.close());

  it("no throttling: every wrong code answered 'invalid code' → bruteForceable, estimate from measured rate, exit 0", async () => {
    const out = await tmpOut("otp-");
    const r = await runCommand("otp-brute", [`${srv.url}/verify`, out], { "body-template": "{\"code\":\"{CODE}\"}", samples: "6" });
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as { sent: number; rateLimited: number; lockout: number; bruteForceable: boolean; estimateSeconds: number | null; secretLeak: unknown[] };
    expect(j.sent).toBe(6);
    expect(j.rateLimited).toBe(0);
    expect(j.lockout).toBe(0);
    expect(j.bruteForceable).toBe(true);
    expect(j.estimateSeconds).toBeGreaterThan(0);
    expect(j.secretLeak).toEqual([{ endpoint: `${srv.url}/rest/2fa/status`, secret: "JBSWY3DPEHPK3PXP" }]);
  });

  it("rate-limited after a few attempts (429) → not bruteForceable", async () => {
    const out = await tmpOut("otp2-");
    lockHits = 0;
    const r = await runCommand("otp-brute", [`${srv.url}/verify-lock`, out], { "body-template": "{\"code\":\"{CODE}\"}", samples: "6" });
    await rmOut(out);
    expect((r.json as { rateLimited: number }).rateLimited).toBeGreaterThanOrEqual(3);
    expect((r.json as { bruteForceable: boolean }).bruteForceable).toBe(false);
  });

  it("captcha escalation (200 with captcha page) → lockout signs, not bruteForceable", async () => {
    const out = await tmpOut("otp3-");
    lockHits = 0;
    const r = await runCommand("otp-brute", [`${srv.url}/verify-captcha`, out], { "body-template": "{\"code\":\"{CODE}\"}", samples: "6" });
    await rmOut(out);
    expect((r.json as { lockout: number }).lockout).toBeGreaterThanOrEqual(4);
    expect((r.json as { bruteForceable: boolean }).bruteForceable).toBe(false);
  });

  it("WAF in front (403 cloudflare for every code) → NOT bruteForceable: a block page is not a wrong-code answer", async () => {
    const out = await tmpOut("otp4-");
    const r = await runCommand("otp-brute", [`${srv.url}/verify-waf`, out], { "body-template": "{\"code\":\"{CODE}\"}", samples: "6" });
    await rmOut(out);
    expect((r.json as { bruteForceable: boolean }).bruteForceable).toBe(false);
    expect((r.json as { estimateSeconds: number | null }).estimateSeconds).toBeNull();
  });

  it("login wall behind the verify endpoint (200 'session expired' page) → NOT bruteForceable", async () => {
    const out = await tmpOut("otp5-");
    const r = await runCommand("otp-brute", [`${srv.url}/verify-wall`, out], { "body-template": "{\"code\":\"{CODE}\"}", samples: "6" });
    await rmOut(out);
    expect((r.json as { bruteForceable: boolean }).bruteForceable).toBe(false);
  });

  it("rate-limit announced in a 200 body → counted as rate-limited", async () => {
    const out = await tmpOut("otp6-");
    const r = await runCommand("otp-brute", [`${srv.url}/verify-rl`, out], { "body-template": "{\"code\":\"{CODE}\"}", samples: "4" });
    await rmOut(out);
    expect((r.json as { rateLimited: number }).rateLimited).toBe(4);
    expect((r.json as { bruteForceable: boolean }).bruteForceable).toBe(false);
  });

  it("usage → exit 2", async () => {
    const r = await runCommand("otp-brute", [`${srv.url}/verify`], {});
    expect(r.code).toBe(2);
  });
});
