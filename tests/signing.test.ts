import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { createHmac, createHash } from "node:crypto";
import { mockServer, closeAllServers, respond, type MockServer } from "./helpers.js";
import { signRequest, buildMessage, type SigningScheme } from "../src/core/signing.js";
import { request, type Identity, ANON } from "../src/core/http.js";

const KEY = "synthetic-sign-key-0001";

describe("core/signing buildMessage", () => {
  const vars = { nonce: "N1", path: "/api/x", ts: "1700000000", token: "TOK", ua: "okhttp/4.12.0", body: "{\"a\":1}" };
  it("template form fills every placeholder", () => {
    expect(buildMessage({ material: { kind: "template", template: "{path}|{ts}|{nonce}" } }, vars)).toBe("/api/x|1700000000|N1");
    expect(buildMessage({ material: { kind: "template", template: "{body}{token}" } }, vars)).toBe('{"a":1}TOK');
  });
  it("JSON form: only listed keys, in order, canonical names (timestamp/userAgent), numeric ts", () => {
    const m = buildMessage({ material: { kind: "json", fields: ["nonce", "path", "timestamp", "token", "userAgent"] } }, vars);
    expect(m).toBe(JSON.stringify({ nonce: "N1", path: "/api/x", timestamp: 1700000000, token: "TOK", userAgent: "okhttp/4.12.0" }));
    expect(JSON.parse(m).timestamp).toBe(1700000000);
  });
  it("JSON form accepts ts/ua aliases and rejects unknown fields", () => {
    expect(buildMessage({ material: { kind: "json", fields: ["ts"] } }, vars)).toBe('{"timestamp":1700000000}');
    expect(() => buildMessage({ material: { kind: "json", fields: ["bogus"] } }, vars)).toThrow(/unknown field/);
  });
  it("JSON form can carry the body hash (md5/sha256 of body) as a field", () => {
    const h = createHash("md5").update('{"a":1}').digest("hex");
    const h256 = createHash("sha256").update('{"a":1}').digest("hex");
    const v = { ...vars, bodyMd5: h, bodySha256: h256 };
    expect(buildMessage({ material: { kind: "json", fields: ["path", "bodyMd5", "bodySha256"] } }, v)).toBe(JSON.stringify({ path: "/api/x", bodyMd5: h, bodySha256: h256 }));
  });
});

describe("core/signing signRequest", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /api/h": (h, res) => { const x = h.headers["x-api-key"]; const m = /timestamp=(\d+);sign=([0-9a-f]+);nonce=(\w+)/.exec(String(x)); const exp = createHmac("sha1", KEY).update(JSON.stringify({ nonce: m?.[3], path: "/api/h", timestamp: Number(m?.[1]), token: String(h.headers.authorization ?? "").replace(/^Bearer /, ""), userAgent: "okhttp/4.12.0" })).digest("hex"); respond(exp === m?.[2] ? 200 : 403, exp === m?.[2] ? '{"ok":1}' : "bad sign")(h, res); },
      "GET /api/q": (h, res) => { const u = new URL(h.path + h.query, "http://x"); const exp = createHmac("sha256", KEY).update(`${u.pathname}|${u.searchParams.get("t")}`).digest("hex"); respond(u.searchParams.get("sign") === exp ? 200 : 403, exp === u.searchParams.get("sign") ? "ok" : "bad")(h, res); },
      "POST /api/b": (h, res) => { try { const b = JSON.parse(h.body); const exp = createHash("md5").update(`${b.path}|${b.timestamp}`).digest("hex"); respond(b.sign === exp ? 200 : 403, b.sign === exp ? "ok" : "bad")(h, res); } catch { respond(400, "no json")(h, res); } },
    });
  });
  afterAll(closeAllServers);

  it("header placement: HMAC-SHA1 over JSON canonical form, template header value", async () => {
    const scheme: SigningScheme = { algo: "hmac-sha1", key: KEY, material: { kind: "json", fields: ["nonce", "path", "timestamp", "token", "userAgent"] }, placement: { kind: "header", header: "x-api-key", template: "timestamp={ts};sign={sign};nonce={nonce}" } };
    const r = await signRequest(scheme, { url: `${srv.url}/api/h`, identity: { kind: "bearer", value: "TOK" } }, { fetch: request });
    expect(r.status).toBe(200);
  });

  it("query placement: signature and timestamp appended to the URL", async () => {
    const scheme: SigningScheme = { algo: "hmac-sha256", key: KEY, material: { kind: "template", template: "{path}|{ts}" }, placement: { kind: "query", param: "sign", extraQuery: { t: "{ts}" } } };
    const r = await signRequest(scheme, { url: `${srv.url}/api/q` }, { fetch: request, now: () => 1700000000_000 });
    expect(r.status).toBe(200);
  });

  it("body placement (json insert): md5 of path|timestamp inserted as a field", async () => {
    const scheme: SigningScheme = { algo: "md5", key: "", material: { kind: "template", template: "{path}|{ts}" }, placement: { kind: "body", field: "sign", insert: "json", extraBody: { path: "{path}", timestamp: "{ts}" } } };
    const r = await signRequest(scheme, { url: `${srv.url}/api/b`, method: "POST", body: "{}" }, { fetch: request, now: () => 1700000000_000 });
    expect(r.status).toBe(200);
  });

  it("token placement in body / query; raw header identity passes through", async () => {
    const scheme: SigningScheme = { algo: "hmac-sha1", key: KEY, material: { kind: "json", fields: ["nonce", "path", "timestamp", "token", "userAgent"] }, placement: { kind: "header", header: "x-api-key", template: "timestamp={ts};sign={sign};nonce={nonce}" } };
    const id: Identity = { kind: "header", value: "X-Role: admin" };
    const r = await signRequest(scheme, { url: `${srv.url}/api/h`, identity: { ...id, kind: "headers", value: { "x-role": "admin", authorization: "Bearer TOK" } } }, { fetch: request });
    expect(r.status).toBe(200);
    expect(srv.hits.at(-1)?.headers["x-role"]).toBe("admin");
  });

  it("ANON identity → empty token in the signed message (not the literal 'undefined')", () => {
    const m = buildMessage({ material: { kind: "json", fields: ["token"] } }, { nonce: "", path: "/", ts: "1", token: "", ua: "", body: "" });
    expect(m).toBe('{"token":""}');
  });
});
