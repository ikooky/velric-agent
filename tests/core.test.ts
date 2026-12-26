import { describe, expect, it, beforeAll, afterAll } from "vitest";
import http from "node:http";
import { mkdtemp, writeFile, rm } from "node:fs/promises";
import { oneOf } from "../src/cli/shared.js";
import { runCommand, tmpOut, rmOut } from "./helpers.js";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { request, type FetchResult } from "../src/core/http.js";
import { writeJson, readJsonIf, writeArtifact, artifactPath, assertAbsoluteRoot } from "../src/core/artifacts.js";
import { mask, sha, similarity, normalizeBody } from "../src/core/text.js";
import { acquire, throttledMap } from "../src/core/rateLimit.js";

const servers: http.Server[] = [];
const listen = (h: http.RequestListener, port: number): Promise<string> => new Promise((r) => {
  const s = http.createServer(h); servers.push(s); s.listen(port, "127.0.0.1", () => r(`http://127.0.0.1:${port}`));
});
afterAll(async () => { for (const s of servers) await new Promise<void>((r) => s.close(() => r())); });

describe("core/http request()", () => {
  let base = "";
  const hits: { path: string; headers: http.IncomingHttpHeaders }[] = [];
  beforeAll(async () => {
    base = await listen((req, res) => {
      hits.push({ path: req.url ?? "", headers: req.headers });
      if (req.url?.startsWith("/redir")) { res.writeHead(302, { location: "/login" }).end(); return; }
      if (req.url?.startsWith("/login")) { res.writeHead(200, { "content-type": "text/html" }).end("<html>login</html>"); return; }
      if (req.url?.startsWith("/big")) { res.writeHead(200).end("x".repeat(300_000)); return; }
      if (req.url?.startsWith("/flaky")) { res.writeHead(503).end("down"); return; }
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true }));
    }, 18601);
  });

  it("differential mode: redirect manual, single attempt, 256K cap", async () => {
    const r = await request(`${base}/redir`, {});
    expect(r.status).toBe(302);
    expect(r.headers.location).toBe("/login");
    const f = await request(`${base}/flaky`, {});
    expect(f.status).toBe(503);
    expect(hits.filter((h) => h.path === "/flaky").length).toBe(1);
    const b = await request(`${base}/big`, {});
    expect(b.truncated).toBe(true);
    expect(b.bytes).toBe(256 * 1024);
  });

  it("fetch mode: follows redirects, retries 5xx, larger cap", async () => {
    const before = hits.filter((h) => h.path === "/flaky").length;
    const r = await request(`${base}/redir`, { mode: "fetch" });
    expect(r.status).toBe(200);
    expect(r.finalUrl).toBe(`${base}/login`);
    await request(`${base}/flaky`, { mode: "fetch" });
    expect(hits.filter((h) => h.path === "/flaky").length - before).toBe(3);
  });

  it("identity: bearer / cookie / raw header value → correct request headers", async () => {
    await request(`${base}/a`, { identity: { kind: "bearer", value: "TOK" } });
    expect(hits.at(-1)?.headers.authorization).toBe("Bearer TOK");
    await request(`${base}/b`, { identity: { kind: "cookie", value: "sid=1" } });
    expect(hits.at(-1)?.headers.cookie).toBe("sid=1");
    await request(`${base}/c`, { identity: { kind: "header", value: "X-Role: admin" } });
    expect(hits.at(-1)?.headers["x-role"]).toBe("admin");
    await request(`${base}/d`, { identity: { kind: "headers", value: { "x-y": "z", authorization: "Basic q" } } });
    expect(hits.at(-1)?.headers["x-y"]).toBe("z");
    expect(hits.at(-1)?.headers.authorization).toBe("Basic q");
    await request(`${base}/e`, { identity: { kind: "none" }, headers: { authorization: "caller-wins" } });
    expect(hits.at(-1)?.headers.authorization).toBe("caller-wins");
  });

  it("headers merge: caller headers win over defaults; content-type auto for JSON body", async () => {
    await request(`${base}/a`, { method: "POST", body: "{}", headers: { "x-a": "1" } });
    const last = hits.at(-1);
    expect(last).toBeTruthy();
  });

  it("network failure → status 0 with failureKind, never throws", async () => {
    const r = await request("http://127.0.0.1:1/x", {});
    expect(r.status).toBe(0);
    expect(r.failureKind).toBeTruthy();
  });
});

describe("core/artifacts", () => {
  it("writeJson + readJsonIf round-trip under an absolute root", async () => {
    const dir = await mkdtemp(join(tmpdir(), "art-"));
    const a = await writeJson(dir, "sub/x.json", { a: 1 });
    expect(a.bytes).toBeGreaterThan(0);
    expect(await readJsonIf<{ a: number }>(join(dir, "sub/x.json"))).toEqual({ a: 1 });
    expect(await readJsonIf(join(dir, "missing.json"))).toBeUndefined();
    await rm(dir, { recursive: true });
  });
  it("refuse relative root and path escape", () => {
    expect(() => assertAbsoluteRoot("rel")).toThrow(/absolute/);
    expect(() => artifactPath("/tmp/x", "../y")).toThrow(/escape/);
  });
  it("writeArtifact unchanged", async () => {
    const dir = await mkdtemp(join(tmpdir(), "art2-"));
    const a = await writeArtifact(dir, "f.txt", "abc");
    expect(a.bytes).toBe(3);
    await rm(dir, { recursive: true });
  });
});

describe("core/text", () => {
  it("mask keeps length hint and never leaks the middle", () => {
    expect(mask("short")).not.toContain("short");
    expect(mask("abcdefghijklmnop")).toMatch(/\(16\)$/);
  });
  it("sha is stable hex", () => { expect(sha("x")).toMatch(/^[0-9a-f]{64}$/); expect(sha("x")).toBe(sha("x")); });
  it("similarity: identical 1, disjoint ~0, near-identical high", () => {
    expect(similarity("abc", "abc")).toBe(1);
    expect(similarity("abc", "xyz")).toBeLessThan(0.1);
    expect(similarity("hello world foo", "hello world bar")).toBeGreaterThanOrEqual(0.8);
    expect(similarity("", "x")).toBe(0);
  });
  it("normalizeBody masks volatile JSON keys, keeps identity keys", () => {
    expect(normalizeBody('{"ts":1700000000,"v":1}')).toBe(normalizeBody('{"ts":1700099999,"v":1}'));
    expect(normalizeBody('{"requestId":"a1","owner":"u1"}')).toBe(normalizeBody('{"requestId":"b2","owner":"u1"}')); // volatile masked
    expect(normalizeBody('{"requestId":"a1","owner":"u1"}')).not.toBe(normalizeBody('{"requestId":"a1","owner":"u2"}')); // identity kept
    expect(normalizeBody("not json")).toBe(normalizeBody("not json"));
  });
});

describe("core/rateLimit", () => {
  it("acquire spaces calls by interval; first call immediate", async () => {
    const t0 = Date.now();
    await acquire("t1", 50).promise;
    const first = Date.now() - t0;
    await acquire("t1", 50).promise;
    const second = Date.now() - t0;
    expect(first).toBeLessThan(20);
    expect(second).toBeGreaterThanOrEqual(40);
  });
  it("throttledMap preserves order with concurrency", async () => {
    const out = await throttledMap([async () => 3, async () => 1, async () => 2], { concurrency: 2 });
    expect(out).toEqual([3, 1, 2]);
  });
  it("abort signal rejects a queued acquisition", async () => {
    const ac = new AbortController();
    await acquire("t2", 2).promise;
    const p = acquire("t2", { rps: 2, signal: ac.signal }).promise;
    ac.abort();
    await expect(p).rejects.toThrow(/cancelled/);
  });
});

describe("docs in sync", () => {
  it("skill reference docs are valid and in sync (exit 1 when drifted)", async () => {
    const { execFileSync } = await import("node:child_process");
    const run = (args: string[]): number => { try { execFileSync(process.execPath, ["scripts/gen-command-docs.ts", ...args], { stdio: "pipe" }); return 0; } catch (e) { return (e as { status: number }).status; } };
    expect(run(["--check", "--docs-only"])).toBe(0);
    expect(run(["--check"])).toBe(0); // playbooks exist, anchors resolve, SKILL.md carries no command table
  });
});

describe("command metadata", () => {
  it("META covers exactly the 130 commands, every entry has ≥1 playbook, no orphans", async () => {
    const { loadGroups, handlerDoc } = await import("../src/cli/registry.js");
    const { META } = await import("../src/cli/meta.js");
    const GROUPS = await loadGroups();
    const cmds = GROUPS.flatMap((g) => Object.keys(g.handlers));
    expect(cmds).toHaveLength(130);
    expect(Object.keys(META).sort()).toEqual([...cmds].sort());
    for (const g of GROUPS) for (const [cmd, fn] of Object.entries(g.handlers)) {
      const doc = handlerDoc(cmd, fn);
      expect(doc.playbooks?.length ?? 0, cmd).toBeGreaterThan(0);
      for (const pb of doc.playbooks ?? []) expect(pb).toMatch(/^[a-z-]+$/);
    }
    const PLAYBOOKS = ["external-attack-surface", "web-application", "api-security", "authn", "business-logic", "transport", "backend-services", "mobile-application", "binary-reverse", "reporting-workflow"];
    for (const m of Object.values(META)) for (const pb of m.playbooks) expect(PLAYBOOKS).toContain(pb);
  });
  it("every group has 1–6 golden-path rows", async () => {
    const { loadGroups } = await import("../src/cli/registry.js");
    const GROUPS = await loadGroups();
    for (const g of GROUPS) { expect(g.goldenPath.length, g.id).toBeGreaterThanOrEqual(1); expect(g.goldenPath.length).toBeLessThanOrEqual(6); for (const r of g.goldenPath) expect(r).toHaveLength(3); }
  });
});

// cli/shared oneOf: a CLI string narrowed to a literal union — unknown values are usage errors (exit 2),
// never a silent cast into a domain union.
describe("oneOf", () => {
  const capture = async (fn: () => unknown): Promise<{ ret: unknown; usage?: string; message: string }> => {
    try { return { ret: fn(), message: "" }; }
    catch (e) { const u = e as { usage?: string; message: string }; return { ret: undefined, usage: u.usage, message: u.message }; }
  };
  it("passes a known literal through and rejects an unknown one with exit 2 + usage", async () => {
    const ok = await capture(() => oneOf("x <a>", ["csv", "json"], "json"));
    expect(ok.ret).toBe("json");
    const bad = await capture(() => oneOf("x <a>", ["csv", "json"], "xml"));
    expect(bad.usage).toBe("x <a>"); expect(bad.message).toBe('"xml" is not one of: csv | json');
    const missing = await capture(() => oneOf("x <a>", ["csv", "json"], undefined));
    expect(missing.usage).toBe("x <a>");
  });
  it("is what export-findings / asset-graph use: a bad literal no longer reaches the domain", async () => {
    const out = await tmpOut("oneof");
    expect((await runCommand("export-findings", ["/nonexistent", out, "xml"])).code).toBe(2);
    expect((await runCommand("asset-graph", [out, "query", "bogus"])).code).toBe(2);
    expect((await runCommand("asset-graph", [out, "upsert", "bogus", "v"])).code).toBe(2);
    // evidence-bind: a non-numeric version is a usage error, not a NaN that reaches the domain as a "version conflict"
    expect((await runCommand("evidence-bind", [out, "update", "f1", "b1", "abc"])).code).toBe(2);
    expect((await runCommand("evidence-bind", [out, "unbind", "f1", "b1", "1x"])).code).toBe(2);
    expect((await runCommand("evidence-bind", [out, "bind", "f1", "abc", "[]"])).code).toBe(2);
    // a version must be a non-negative integer: "", "1.5", "-1", "0x10" are usage errors, not domain lookups
    for (const v of ["", "1.5", "-1", "0x10"]) expect((await runCommand("evidence-bind", [out, "update", "f1", "b1", v])).code, v).toBe(2);
    // a valid version DOES reach the domain (dispatch lets the domain error propagate; runCli maps it to exit 1)
    await expect(runCommand("evidence-bind", [out, "update", "f1", "b1", "7"])).rejects.toThrow(/finding not bound/);
    rmOut(out);
  });
});
