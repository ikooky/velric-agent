import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, respond, type MockServer } from "./helpers.js";
import { writeFile } from "node:fs/promises";

// dir-fuzz runs through strategies/discovery: judge decides reachability, the caller's
// --match-status / --filter-size apply only to judged hits, recursion follows directory hits.
const SOFT = "<html><body><h1>Not Found</h1><p>The page you requested does not exist. Please check the address and try again, or return to the home page to browse the available content.</p><body></html>";

describe("dir-fuzz", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /api": respond(301, "", { location: "/api/" }),
      "GET /api/": respond(200, "<html><body><h1>API root</h1><p>version 3 endpoints: /users /orders /items</p></body></html>"),
      "GET /api/users": respond(200, '{"users":[{"id":1,"name":"a"},{"id":2,"name":"b"}]}', { "content-type": "application/json" }),
      "GET /login": respond(200, "<html><body><h1>Sign in</h1><p>Please enter your username and password to continue.</p><form><input type=password></form></body></html>"), // login page → not a hit
      "GET /denied": respond(403, '{"error":"forbidden"}'),
      "*": respond(200, SOFT),
    });
  });
  afterAll(() => srv.close());

  it("keeps judged content hits, drops soft-404 / login wall / 403; a 301-to-trailing-slash is a directory signal that drives recursion", async () => {
    const out = await tmpOut("dirfuzz");
    const wl = `${out}/words.txt`;
    await writeFile(wl, "api\nlogin\ndenied\nusers\n");
    const r = await runCommand("dir-fuzz", [out], { url: `${srv.url}/FUZZ`, "wordlist-file": wl, recursion: true });
    expect(r.code).toBe(0);
    const doc = r.json as { hits: { url: string; status: number; size: number; words: number; contentType: string; depth: number }[]; calibration: { words: string[]; softStatus: number | null }; probed: number };
    const paths = doc.hits.map((h) => new URL(h.url).pathname);
    expect(paths).toContain("/api/users"); // depth 1: /api 301→/api/ made /api/FUZZ a recursion template, "users" hit there
    expect(paths).not.toContain("/api");   // a 3xx is a directory signal, never a content hit
    expect(paths).not.toContain("/login"); // judge: login page
    expect(paths).not.toContain("/denied");// judge: denied
    expect(paths).not.toContain("/users"); // depth 0 /users is soft-404
    expect(doc.hits.find((h) => h.url.endsWith("/api/users"))!.depth).toBe(1);
    for (const h of doc.hits) { expect(h.size).toBeGreaterThan(0); expect(h.words).toBeGreaterThan(0); expect(h.contentType).toBeTruthy(); }
    expect(doc.calibration.words.length).toBeGreaterThan(0);
    expect(doc.calibration.softStatus).toBe(200);
    rmOut(out);
  });

  it("--match-status / --filter-size narrow judged hits only (never promote a miss)", async () => {
    const out = await tmpOut("dirfuzz2");
    const wl = `${out}/words.txt`;
    await writeFile(wl, "api\nlogin\nusers\n");
    const r = await runCommand("dir-fuzz", [out], { url: `${srv.url}/FUZZ`, "wordlist-file": wl, recursion: true, "match-status": "200" });
    expect(r.code).toBe(0);
    expect((r.json as { hits: { url: string }[] }).hits.map((h) => new URL(h.url).pathname)).toEqual(["/api/users"]);
    const out2 = await tmpOut("dirfuzz2b");
    await writeFile(`${out2}/words.txt`, "api\nusers\n");
    const r2 = await runCommand("dir-fuzz", [out2], { url: `${srv.url}/FUZZ`, "wordlist-file": `${out2}/words.txt`, recursion: true, "filter-size": String(Buffer.byteLength('{"users":[{"id":1,"name":"a"},{"id":2,"name":"b"}]}')) });
    expect(r2.code).toBe(1); // the only content hit is filtered by size
    rmOut(out); rmOut(out2);
  });

  it("no hit → exit 1", async () => {
    const out = await tmpOut("dirfuzz3");
    const wl = `${out}/words.txt`;
    await writeFile(wl, "nothing-here\nzzz\n");
    const r = await runCommand("dir-fuzz", [out], { url: `${srv.url}/FUZZ`, "wordlist-file": wl });
    expect(r.code).toBe(1);
    rmOut(out);
  });

  it("usage → exit 2", async () => {
    expect((await runCommand("dir-fuzz", [])).code).toBe(2);
  });
});
