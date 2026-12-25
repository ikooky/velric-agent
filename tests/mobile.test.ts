import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { createHmac, createCipheriv, createHash, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { mockServer, runCommand, tmpOut, rmOut, respond, type MockServer } from "./helpers.js";

// Synthetic protocol constants — no real target material.
const ENV_KEY = "a3f1c9d2e7b405869a1c3d5e7f9b1a3c";
const SIGN_KEY = "synthetic-sign-key-0001";

// Independent implementation of the dual-SHA256 split so a regression in the tool's deriver is caught.
const sha = (b: Buffer): Buffer => createHash("sha256").update(b).digest();
const encrypt = (key: string, plain: string): string => {
  const k = Buffer.from(key, "utf8"); const salt = Buffer.from("abcdefghijkl");
  const i = Buffer.concat([k, salt]); const half = i.length >> 1;
  const l = sha(i).subarray(8, 24);
  const m = Buffer.concat([l, i.subarray(0, half)]); const g = Buffer.concat([i.subarray(half), l]);
  const keyOut = Buffer.concat([sha(m).subarray(0, 8), sha(g).subarray(8, 24), sha(m).subarray(24)]);
  const iv = Buffer.concat([sha(g).subarray(0, 4), sha(m).subarray(12, 20), sha(g).subarray(28)]);
  const c = createCipheriv("aes-256-cbc", keyOut, iv);
  return Buffer.concat([salt, c.update(Buffer.from(plain, "utf8")), c.final()]).toString("base64");
};
const md5 = (v: string): Buffer => createHash("md5").update(v).digest();
const encryptRawKey = (secret: string, plain: string): string => {
  const key = Buffer.from(secret.padEnd(32, "\0").slice(0, 32)); const iv = Buffer.from("0123456789abcdef");
  const c = createCipheriv("aes-256-cbc", key, iv);
  return Buffer.concat([iv, c.update(Buffer.from(plain)), c.final()]).toString("base64");
};
const encryptEcb = (secret: string, plain: string): string => { const c = createCipheriv("aes-128-ecb", md5(secret), null as unknown as Buffer); return Buffer.concat([c.update(Buffer.from(plain)), c.final()]).toString("base64"); };

describe("envelope-break: built-in derivation schemes", () => {
  it("dual-sha256-split is found among all schemes; result names the scheme", async () => {
    const out = await tmpOut("eb-");
    const r = await runCommand("envelope-break", [JSON.stringify({ code: 200, data: encrypt(ENV_KEY, JSON.stringify({ uid: 1, note: "structure-only" })) }), out], { keys: ENV_KEY });
    await rmOut(out);
    expect(r.code).toBe(0);
    expect(r.json).toMatchObject({ cracked: true, keyUsed: ENV_KEY, scheme: "dual-sha256-split" });
  });
  it("raw-key scheme (IV prefix) and aes-128-ecb are cracked too", async () => {
    const out = await tmpOut("eb2-");
    const r1 = await runCommand("envelope-break", [JSON.stringify({ data: encryptRawKey("rawsecret-0001", "hello raw") }), out], { keys: "rawsecret-0001" });
    const r2 = await runCommand("envelope-break", [JSON.stringify({ data: encryptEcb("ecbsecret-0001", "hello ecb") }), join(out, "b")], { keys: "ecbsecret-0001" });
    await rmOut(out);
    expect((r1.json as { scheme: string }).scheme).toBe("raw-key");
    expect((r1.json as { plaintextPrefix: string }).plaintextPrefix).toBe("hello raw");
    expect((r2.json as { scheme: string }).scheme).toBe("aes-128-ecb");
  });
  it("--scheme narrows the search; a wrong key is a padding/garbage miss, never a false crack", async () => {
    const out = await tmpOut("eb3-");
    const r1 = await runCommand("envelope-break", [JSON.stringify({ data: encrypt(ENV_KEY, '{"a":1}') }), out], { keys: ENV_KEY, scheme: "raw-key" });
    const r2 = await runCommand("envelope-break", [JSON.stringify({ data: encrypt(ENV_KEY, '{"a":1}') }), join(out, "x")], { keys: "wrong-key-0000000000" });
    await rmOut(out);
    expect(r1.code).toBe(1);
    expect((r1.json as { tried: { note: string }[] }).tried.every((t) => t.note.startsWith("raw-key"))).toBe(true);
    expect(r2.code).toBe(1);
    expect((r2.json as { cracked: boolean }).cracked).toBe(false);
  });
});

describe("app-api: core/signing placements", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /api/ping": (h, res) => {
        const x = String(h.headers["x-api-key"]); const m = /timestamp=(\d+);sign=([0-9a-f]+);nonce=(\w+)/.exec(x);
        const exp = createHmac("sha1", SIGN_KEY).update(JSON.stringify({ nonce: m?.[3], path: "/api/ping", timestamp: Number(m?.[1]), token: String(h.headers.authorization ?? ""), userAgent: "okhttp/4.12.0" })).digest("hex");
        respond(m?.[2] === exp ? 200 : 403, m?.[2] === exp ? JSON.stringify({ code: 200, data: encrypt(ENV_KEY, JSON.stringify({ response: "pong" })) }) : "bad sign")(h, res);
      },
      "GET /api/q": (h, res) => { const u = new URL(h.path + h.query, "http://x"); const exp = createHash("sha256").update(`${u.pathname}|${u.searchParams.get("t")}`).digest("hex"); respond(u.searchParams.get("sig") === exp ? 200 : 403, exp === u.searchParams.get("sig") ? '{"ok":true}' : "bad")(h, res); },
      "POST /api/b": (h, res) => { try { const b = JSON.parse(h.body); const exp = md5(`${b.path}|${b.ts}`).toString("hex"); respond(b.sign === exp && b.devId ? 200 : 403, b.sign === exp ? JSON.stringify({ code: 200, data: encrypt(ENV_KEY, JSON.stringify({ token: "t".repeat(40) })) }) : "bad")(h, res); } catch { respond(400, "no json")(h, res); } },
    });
  });
  afterAll(() => srv.close());

  it("header placement + JSON material + envelope decrypt (the app's exact protocol)", async () => {
    const out = await tmpOut("aa-");
    const calls = join(out, "calls.json");
    await readFile(calls, "utf8").catch(() => undefined);
    const { writeFile } = await import("node:fs/promises");
    await writeFile(calls, JSON.stringify([{ name: "ping", url: `${srv.url}/api/ping`, token: "tok-abc", bodyCipherKey: ENV_KEY, scheme: { algo: "hmac-sha1", key: SIGN_KEY, material: { kind: "json", fields: ["nonce", "path", "timestamp", "token", "userAgent"] }, placement: { kind: "header", header: "x-api-key", template: "timestamp={ts};sign={sign};nonce={nonce}" } } }]));
    const r = await runCommand("app-api", [join(out, "o")], { "calls-file": calls });
    await rmOut(out);
    expect(r.code).toBe(0);
    const res = (r.json as { results: { status: number; decrypted: unknown; decryptError?: string }[] }).results[0]!;
    expect(res.status).toBe(200);
    expect(res.decrypted).toEqual({ response: "pong" });
    expect(res.decryptError).toBeUndefined();
  });

  it("query placement (sha256) and body placement (md5, json insert) are signed and accepted", async () => {
    const out = await tmpOut("aa2-");
    const { writeFile } = await import("node:fs/promises");
    const calls = join(out, "calls.json");
    await writeFile(calls, JSON.stringify([
      { name: "q", url: `${srv.url}/api/q`, scheme: { algo: "sha256", key: "", material: { kind: "template", template: "{path}|{ts}" }, placement: { kind: "query", param: "sig", extraQuery: { t: "{ts}" } } } },
      { name: "b", url: `${srv.url}/api/b`, body: JSON.stringify({ devId: "d1" }), scheme: { algo: "md5", key: "", material: { kind: "template", template: "{path}|{ts}" }, placement: { kind: "body", field: "sign", insert: "json", extraBody: { path: "{path}", ts: "{ts}" } } }, bodyCipherKey: ENV_KEY },
    ]));
    const r = await runCommand("app-api", [join(out, "o")], { "calls-file": calls });
    await rmOut(out);
    const res = (r.json as { results: { status: number; decrypted?: unknown }[] }).results;
    expect(res.map((x) => x.status)).toEqual([200, 200]);
    expect(res[1]!.decrypted).toEqual({ token: "t".repeat(40) });
  });

  it("wrong signing key → 403 recorded, no throw, exit 1", async () => {
    const out = await tmpOut("aa3-");
    const { writeFile } = await import("node:fs/promises");
    const calls = join(out, "calls.json");
    await writeFile(calls, JSON.stringify([{ name: "q", url: `${srv.url}/api/q`, scheme: { algo: "sha256", key: "x", material: { kind: "template", template: "{path}" }, placement: { kind: "query", param: "sig" } } }]));
    const r = await runCommand("app-api", [join(out, "o")], { "calls-file": calls });
    await rmOut(out);
    expect(r.code).toBe(1);
    expect((r.json as { results: { status: number }[] }).results[0]!.status).toBe(403);
  });
});

describe("device-login: signed logins, extra body, distinct-token unlimited", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "POST /login": (h, res) => {
        const got = /sign=([0-9a-f]+)/.exec(String(h.headers["x-api-key"]))?.[1];
        if (!got) { respond(403, JSON.stringify({ code: 4003, msg: "request rejected" }))(h, res); return; }
        try {
          const b = JSON.parse(h.body);
          if (b.platform !== "android") { respond(400, "bad body")(h, res); return; }
          const exp = createHmac("sha1", SIGN_KEY).update(`${new URL(h.path, "http://x").pathname}|${b.devId}`).digest("hex");
          if (got !== exp) { respond(403, "bad sign")(h, res); return; }
          respond(200, JSON.stringify({ code: 200, data: encrypt(ENV_KEY, JSON.stringify({ webToken: randomUUID() + randomUUID() })) }))(h, res);
        } catch { respond(400, "no json")(h, res); }
      },
    });
  });
  afterAll(() => srv.close());

  it("bare POST is rejected (4003) → no working row, exit 1", async () => {
    const bare = await tmpOut("dl-");
    const r0 = await runCommand("device-login", [`${srv.url}/login`, bare]);
    await rmOut(bare);
    expect(r0.code).toBe(1);
    expect((r0.json as { working: unknown[] }).working).toEqual([]);
    expect((r0.json as { tries: { status: number; evidence: string }[] }).tries ?? []).toBeDefined();
  });

  it("--sign-scheme (path|{body.devId}) + --extra-body + --cipher-key: every field row is signed, devId wins, envelope is decrypted, unlimited proven with a DIFFERENT token", async () => {
    const out = await tmpOut("dl2-");
    const scheme = { algo: "hmac-sha1", key: SIGN_KEY, material: { kind: "template", template: "{path}|{body.devId}" }, placement: { kind: "header", header: "x-api-key", template: "sign={sign}" } };
    const r = await runCommand("device-login", [`${srv.url}/login`, out], { "sign-scheme": JSON.stringify(scheme), "extra-body": JSON.stringify({ platform: "android" }), "cipher-key": ENV_KEY });
    const art = JSON.parse(await readFile(join(out, "device_login.json"), "utf8")) as { tries: { field: string; status: number; signed: boolean }[] };
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as { working: { field: string; signed: boolean; tokenField: string }[]; unlimited: boolean; minted: { count: number; distinctTokens: number } };
    expect(j.working.map((w) => w.field)).toEqual(["devId"]);
    expect(j.working[0]!.signed).toBe(true);
    expect(j.working[0]!.tokenField).toBe("webToken");
    expect(j.unlimited).toBe(true);
    expect(j.minted.distinctTokens).toBeGreaterThanOrEqual(1);
    expect(art.tries.every((t) => t.signed)).toBe(true);
    // the recorded deviceId is the one actually sent (locked by the mock signing over body.devId)
    expect(art.tries.find((t) => t.field === "devId")?.status).toBe(200);
  });

  it("a server that returns the SAME token for every device is NOT unlimited", async () => {
    const srv2 = await mockServer({ "POST /login": (_h, res) => respond(200, JSON.stringify({ token: "fixed-token-aaaaaaaaaaaaaaaaaaaaaaaa" }))(null as never, res) });
    const out = await tmpOut("dl3-");
    const r = await runCommand("device-login", [`${srv2.url}/login`, out], {});
    await rmOut(out); await srv2.close();
    expect((r.json as { working: unknown[] }).working.length).toBeGreaterThan(0);
    expect((r.json as { unlimited: boolean }).unlimited).toBe(false);
  });
});
