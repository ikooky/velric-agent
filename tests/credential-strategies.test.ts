import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, respond, type MockServer } from "./helpers.js";
import { writeFile } from "node:fs/promises";

// cred-brute / spray share strategies/credential: one semantic classifier (core/verdict classifyResponse),
// serial attempts, per-user stop rules. A 200 login-page echo is NOT a valid credential.
describe("credential strategies", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "POST /login": (h, res) => {
        const u = /"u":"([^"]*)"/.exec(h.body)?.[1] ?? "";
        const p = /"p":"([^"]*)"/.exec(h.body)?.[1] ?? "";
        if (u === "alice" && p === "Correct1!") return respond(200, '{"token":"eyJhbGciOiJIUzI1NiJ9.payload.sig","user":{"id":7}}')(h, res);
        if (u === "bob") return respond(429, '{"error":"Too many requests"}')(h, res);
        if (u === "carol") return respond(200, "<html><body><h1>Sign in</h1><p>Please enter your username and password to continue.</p><form><input type=password></form></body></html>")(h, res); // login page echo → must NOT be valid
        if (u === "dave") return respond(200, '{"error":"account is locked due to too many failed attempts"}')(h, res);
        return respond(401, '{"error":"invalid credentials"}')(h, res);
      },
    });
  });
  afterAll(() => srv.close());

  const pairsFile = async (out: string) => { const f = `${out}/pairs.json`; await writeFile(f, JSON.stringify([{ user: "alice", pass: "wrong" }, { user: "alice", pass: "Correct1!" }, { user: "carol", pass: "x" }, { user: "dave", pass: "x" }, { user: "bob", pass: "x" }])); return f; };

  it("cred-brute: only a token-bearing 2xx is valid; login-page echo / locked / 429 are classified, not valid", async () => {
    const out = await tmpOut("cred");
    const r = await runCommand("cred-brute", [srv.url + "/login", out], { "pairs-file": await pairsFile(out), "body-template": '{"u":"{USER}","p":"{PASS}"}' });
    expect(r.code).toBe(0);
    const doc = r.json as { tried: number; valid: number; hits: { user: string; pass: string; status: number; semantic: string }[]; semantics: Record<string, number>; throttled: boolean };
    expect(doc.tried).toBe(5);
    expect(doc.valid).toBe(1);
    expect(doc.hits).toEqual([{ user: "alice", pass: "Correct1!", status: 200, semantic: "auth-ok", ms: expect.any(Number), bodyPrefix: expect.any(String) }]);
    expect(doc.semantics["unknown"]).toBe(1);   // carol: login page echo → not auth-ok
    expect(doc.semantics["locked"]).toBe(1);    // dave
    expect(doc.semantics["rate-limited"]).toBe(1); // bob
    expect(doc.semantics["bad-cred"]).toBe(1);
    expect(doc.throttled).toBe(true);
    rmOut(out);
  });

  it("spray: per-user budget, stops a user on valid / lockout / throttle; throttle ends the spray; echo is not a hit", async () => {
    const out = await tmpOut("spray");
    const r = await runCommand("spray", [srv.url + "/login", out], { users: "carol,alice,zed,bob,dave", passwords: "x,Correct1!", "body-template": '{"u":"{USER}","p":"{PASS}"}', delay: "0" });
    expect(r.code).toBe(0);
    const doc = r.json as { tried: number; hits: { user: string; password: string; classification: string }[]; lockedUsers: string[]; throttled: boolean };
    expect(doc.hits.map((h) => `${h.user}:${h.classification}`)).toEqual(["alice:ok", "bob:throttled"]);
    expect(doc.hits.every((h) => h.user !== "carol")).toBe(true); // echo → bad-cred, never a hit
    expect(doc.tried).toBe(7); // carol 2 (budget, both bad-cred) + alice 2 (wrong, then valid → stop) + zed 2 (budget) + bob 1 (throttle → abort before dave)
    expect(doc.throttled).toBe(true);
    expect(doc.lockedUsers).toEqual([]); // bob throttled first → spray aborted before dave
    rmOut(out);
  });

  it("spray: lockout is recorded per user and stops that user", async () => {
    const out = await tmpOut("spray2");
    const r = await runCommand("spray", [srv.url + "/login", out], { users: "dave,zed", passwords: "a,b", "body-template": '{"u":"{USER}","p":"{PASS}"}', delay: "0" });
    const doc = r.json as { hits: { user: string; classification: string }[]; lockedUsers: string[] };
    expect(doc.lockedUsers).toEqual(["dave"]);
    expect(doc.hits[0]).toMatchObject({ user: "dave", classification: "locked" });
    rmOut(out);
  });

  it("usage → exit 2", async () => {
    expect((await runCommand("cred-brute", [])).code).toBe(2);
    expect((await runCommand("spray", [])).code).toBe(2);
  });
});
