import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { writeFile, rm, mkdtemp } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer } from "./helpers.js";

// reset-abuse: "answer accepted" and "new password authenticates" are core/verdict
// decisions. A 2xx login page / WAF page is not an accepted answer, and a 200 whose
// body merely mentions "authentication"/"jwt" is not a login. Output shape is frozen.
describe("reset-abuse", () => {
  let srv: MockServer;
  let answersFile: string;
  const loginWall = `<html><body><h1>Sign in</h1><p>Enter your credentials to access the account dashboard. Multi-factor authentication is required for every login on this network; a one-time code will be sent to your registered device after your password is accepted.</p><form><input name=email><input name=password></form></body></html>`;
  beforeAll(async () => {
    answersFile = join(await mkdtemp(join(tmpdir(), "reset-abuse-")), "answers.txt");
    await writeFile(answersFile, "paris\nlondon\nblue\n");
    srv = await mockServer({
      "POST /reset": (h, res) => {
        const answer = decodeURIComponent((/answer=([^&]*)/.exec(h.body)?.[1] ?? ""));
        const email = decodeURIComponent((/email=([^&]*)/.exec(h.body)?.[1] ?? ""));
        if (email === "alice@example.test" && answer === "london") {
          // The accepted answer — the response even echoes the stored hash.
          res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, message: "security answer verified, password updated", user: { email: "alice@example.test", password: "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8" } }));
          return;
        }
        res.writeHead(401, { "content-type": "application/json" }).end(JSON.stringify({ ok: false, message: "wrong security answer" }));
      },
      "POST /login": (_h, res) => res.writeHead(200, { "content-type": "application/json", "set-cookie": "session=abcdefghijklmnop; Path=/" }).end(JSON.stringify({ token: "abcdefghijklmnopqrstuvwxyz", user: "alice" })),
      "POST /login-wall": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(loginWall),
      "POST /reset-wall": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(loginWall),
      "POST /reset-waf": (_h, res) => res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<title>Attention Required! | Cloudflare</title>"),
      "POST /reset-badmsg": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: false, error: "security answer incorrect" })),
    });
  });
  afterAll(async () => { await srv.close(); await rm(join(answersFile, ".."), { force: true, recursive: true }); });

  it("dictionary answer accepted + new password authenticates → takeover, hash echo, exit 0; stops at the accepted answer", async () => {
    const out = await tmpOut("ra-");
    const r = await runCommand("reset-abuse", [`${srv.url}/reset`, `${srv.url}/login`, out], { "answers-file": answersFile, email: "alice@example.test", "reset-template": "email={EMAIL}&answer={ANSWER}&new={NEWPASS}" });
    await rmOut(out);
    expect(r.code).toBe(0);
    expect((r.json as { tried: number }).tried).toBe(2);
    expect((r.json as { acceptedAnswers: string[] }).acceptedAnswers).toEqual(["london"]);
    expect((r.json as { takeover: boolean }).takeover).toBe(true);
    expect((r.json as { hashEcho: string | null }).hashEcho).toMatch(/^[a-f0-9]{64}$/);
    expect((r.json as { evidence: string }).evidence).toMatch(/full account takeover/);
  });

  it("no answer accepted → no takeover, evidence says so, exit 1 (ran, nothing found)", async () => {
    const out = await tmpOut("ra2-");
    const r = await runCommand("reset-abuse", [`${srv.url}/reset`, `${srv.url}/login`, out], { "answers-file": answersFile, email: "bob@example.test", "reset-template": "email={EMAIL}&answer={ANSWER}&new={NEWPASS}" });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as { acceptedAnswers: string[] }).acceptedAnswers).toEqual([]);
    expect((r.json as { takeover: boolean }).takeover).toBe(false);
    expect((r.json as { evidence: string }).evidence).toBe("reset never accepted");
  });

  it("200 with a rejection message is NOT an accepted answer", async () => {
    const out = await tmpOut("ra3-");
    const r = await runCommand("reset-abuse", [`${srv.url}/reset-badmsg`, `${srv.url}/login`, out], { "answers-file": answersFile, email: "alice@example.test", "reset-template": "email={EMAIL}&answer={ANSWER}&new={NEWPASS}" });
    await rmOut(out);
    expect((r.json as { acceptedAnswers: string[] }).acceptedAnswers).toEqual([]);
    expect((r.json as { takeover: boolean }).takeover).toBe(false);
  });

  it("reset endpoint that answers every attempt with a login page → nothing accepted", async () => {
    const out = await tmpOut("ra4-");
    const r = await runCommand("reset-abuse", [`${srv.url}/reset-wall`, `${srv.url}/login`, out], { "answers-file": answersFile, email: "alice@example.test", "reset-template": "email={EMAIL}&answer={ANSWER}&new={NEWPASS}" });
    await rmOut(out);
    expect((r.json as { acceptedAnswers: string[] }).acceptedAnswers).toEqual([]);
    expect((r.json as { takeover: boolean }).takeover).toBe(false);
  });

  it("WAF in front of the reset endpoint → nothing accepted, no crash", async () => {
    const out = await tmpOut("ra5-");
    const r = await runCommand("reset-abuse", [`${srv.url}/reset-waf`, `${srv.url}/login`, out], { "answers-file": answersFile, email: "alice@example.test", "reset-template": "email={EMAIL}&answer={ANSWER}&new={NEWPASS}" });
    await rmOut(out);
    expect((r.json as { acceptedAnswers: string[] }).acceptedAnswers).toEqual([]);
    expect((r.json as { takeover: boolean }).takeover).toBe(false);
  });

  it("answer accepted but the login lands on a login page (200, mentions 'authentication') → NOT a takeover", async () => {
    const out = await tmpOut("ra6-");
    const r = await runCommand("reset-abuse", [`${srv.url}/reset`, `${srv.url}/login-wall`, out], { "answers-file": answersFile, email: "alice@example.test", "reset-template": "email={EMAIL}&answer={ANSWER}&new={NEWPASS}" });
    await rmOut(out);
    expect((r.json as { acceptedAnswers: string[] }).acceptedAnswers).toEqual(["london"]);
    expect((r.json as { takeover: boolean }).takeover).toBe(false);
    expect((r.json as { evidence: string }).evidence).toMatch(/new password login returned 200/);
  });

  it("usage → exit 2", async () => {
    const r = await runCommand("reset-abuse", [`${srv.url}/reset`, `${srv.url}/login`, "/tmp/x"], {});
    expect(r.code).toBe(2);
  });
});
