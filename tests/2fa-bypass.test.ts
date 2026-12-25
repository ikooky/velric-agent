import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer } from "./helpers.js";

// 2fa-bypass: whether the pre-OTP session "reached protected content" and whether
// the verify call was "accepted" are core/verdict decisions. A 200 login wall is not
// a skipped step and not a reusable code. Output shape (TwoFaProbe.verdict) is frozen.
describe("2fa-bypass", () => {
  let srv: MockServer;
  const wall = `<html><body><h1>Sign in</h1><p>Enter your username and password to reach your account. If your account has two-factor authentication enabled you will be asked for a verification code after your password is accepted.</p><form><input name=user><input name=pass></form></body></html>`;
  const dashboard = `<html><body><h1>Account overview</h1><nav>Billing Profile Security Settings</nav><table>${"<tr><td>invoice 10%d</td><td>paid</td><td>2026-0%d</td></tr>".repeat(3)}</table><p>Your membership renews on the first of every month and the payment method on file is charged automatically unless cancelled a week before the renewal date.</p></body></html>`;
  let verifyCalls = 0;
  beforeAll(async () => {
    srv = await mockServer({
      // Login answers with an OTP challenge (tmp token), session cookie is pre-OTP.
      "POST /login": (_h, res) => res.writeHead(200, { "content-type": "application/json", "set-cookie": "preotp=abcdefghijklmnop; Path=/" }).end(JSON.stringify({ mfaRequired: true, tmpToken: "tmp-abcdef123456", message: "enter the verification code from your authenticator app" })),
      "GET /account": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(dashboard),
      "GET /account-wall": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(wall),
      "GET /account-bounce": (_h, res) => res.writeHead(302, { location: "/login" }).end(),
      "GET /api/2fa/status": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ enabled: true, method: "totp" })),
      "POST /verify": (_h, res) => {
        verifyCalls++;
        // Replayable: every call is accepted and mints a full session.
        res.writeHead(200, { "content-type": "application/json", "set-cookie": "session=zyxwvutsrqponml; Path=/; Max-Age=2592000; remember_device=1" }).end(JSON.stringify({ ok: true, token: "abcdefghijklmnopqrstuvwxyz" }));
      },
      "POST /verify-once": (_h, res) => {
        verifyCalls++;
        if (verifyCalls % 2 === 1) { res.writeHead(200, { "content-type": "application/json", "set-cookie": "session=zyxwvutsrqponml; Path=/" }).end(JSON.stringify({ ok: true, token: "abcdefghijklmnopqrstuvwxyz" })); return; }
        res.writeHead(401, { "content-type": "application/json" }).end(JSON.stringify({ ok: false, error: "code already used" }));
      },
      "POST /verify-wall": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(wall),
      "POST /verify-reject": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: false, error: "invalid verification code" })),
      // Login that bounces to the login page: no OTP step at all.
      "POST /login-plain": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(wall),
    });
  });
  afterAll(() => srv.close());

  const probe = (r: { json: unknown }, name: string): { verdict: string; evidence: string } | undefined => (r.json as { probes: { name: string; verdict: string; evidence: string }[] }).probes.find((x) => x.name === name);

  it("pre-OTP session reaches the protected page and the code replays → bypass + reusable, exit 0", async () => {
    const out = await tmpOut("2fa-");
    verifyCalls = 0;
    const r = await runCommand("2fa-bypass", [`${srv.url}/login`, `${srv.url}/verify`, `${srv.url}/account`, out], { "body-template": "user={USER}&pass={PASS}", user: "alice", pass: "secret", code: "123456" });
    await rmOut(out);
    expect(r.code).toBe(0);
    expect((r.json as { otpStepDetected: boolean }).otpStepDetected).toBe(true);
    expect(probe(r, "otp-step-skip")).toMatchObject({ verdict: "bypass" });
    expect(probe(r, "2fa-status-readable")).toMatchObject({ verdict: "inconclusive" });
    expect(probe(r, "otp-replay")).toMatchObject({ verdict: "reusable" });
    expect(probe(r, "trust-cookie")).toMatchObject({ verdict: "inconclusive" });
  });

  it("protected URL answers 200 with a login wall → step NOT skipped (safe)", async () => {
    const out = await tmpOut("2fa2-");
    verifyCalls = 0;
    const r = await runCommand("2fa-bypass", [`${srv.url}/login`, `${srv.url}/verify`, `${srv.url}/account-wall`, out], { "body-template": "user={USER}&pass={PASS}", user: "alice", pass: "secret" });
    await rmOut(out);
    expect(probe(r, "otp-step-skip")).toMatchObject({ verdict: "safe" });
    expect(probe(r, "otp-replay")).toMatchObject({ verdict: "inconclusive" });
    expect(r.code).toBe(1);
  });

  it("protected URL bounces to the login page (302) → step NOT skipped (safe)", async () => {
    const out = await tmpOut("2fa3-");
    const r = await runCommand("2fa-bypass", [`${srv.url}/login`, `${srv.url}/verify`, `${srv.url}/account-bounce`, out], { "body-template": "user={USER}&pass={PASS}", user: "alice", pass: "secret" });
    await rmOut(out);
    expect(probe(r, "otp-step-skip")).toMatchObject({ verdict: "safe" });
    expect(probe(r, "otp-step-skip")!.evidence).toMatch(/login-redirect/);
  });

  it("second use of the code rejected (401) → safe, exit 1", async () => {
    const out = await tmpOut("2fa4-");
    verifyCalls = 0;
    const r = await runCommand("2fa-bypass", [`${srv.url}/login`, `${srv.url}/verify-once`, `${srv.url}/account-wall`, out], { "body-template": "user={USER}&pass={PASS}", user: "alice", pass: "secret", code: "123456" });
    await rmOut(out);
    expect(probe(r, "otp-replay")).toMatchObject({ verdict: "safe" });
    expect(r.code).toBe(1);
  });

  it("verify answers 200 with a login wall twice → NOT reusable", async () => {
    const out = await tmpOut("2fa5-");
    const r = await runCommand("2fa-bypass", [`${srv.url}/login`, `${srv.url}/verify-wall`, `${srv.url}/account-wall`, out], { "body-template": "user={USER}&pass={PASS}", user: "alice", pass: "secret", code: "123456" });
    await rmOut(out);
    expect(probe(r, "otp-replay")).toMatchObject({ verdict: "safe" });
    expect(r.code).toBe(1);
  });

  it("verify answers 200 with 'invalid verification code' → NOT accepted, NOT reusable", async () => {
    const out = await tmpOut("2fa6-");
    const r = await runCommand("2fa-bypass", [`${srv.url}/login`, `${srv.url}/verify-reject`, `${srv.url}/account-wall`, out], { "body-template": "user={USER}&pass={PASS}", user: "alice", pass: "secret", code: "000000" });
    await rmOut(out);
    expect(probe(r, "otp-replay")).toMatchObject({ verdict: "safe" });
  });

  it("login page without any OTP wording → otpStepDetected false", async () => {
    const out = await tmpOut("2fa7-");
    const r = await runCommand("2fa-bypass", [`${srv.url}/login-plain`, `${srv.url}/verify`, `${srv.url}/account-wall`, out], { "body-template": "user={USER}&pass={PASS}", user: "alice", pass: "secret" });
    await rmOut(out);
    expect((r.json as { otpStepDetected: boolean }).otpStepDetected).toBe(false);
  });

  it("usage → exit 2", async () => {
    const r = await runCommand("2fa-bypass", [`${srv.url}/login`], {});
    expect(r.code).toBe(2);
  });
});
