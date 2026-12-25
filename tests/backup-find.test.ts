import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, respond, type MockServer } from "./helpers.js";

// backup-find (dir-fuzz --preset backups): per-candidate verdict through core/verdict.
const SOFT = "<html><body><h1>Not Found</h1><p>The page you requested does not exist. Please check the address and try again, or return to the home page to browse the available content.</p><body></html>";

describe("backup-find", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /index.php.bak": respond(200, "<?php\n// legacy entry point\ndefine('DB_HOST', 'db.internal');\n$cfg = array('user' => 'app', 'pass' => 'x');\n", { "content-type": "application/octet-stream" }),
      "GET /config.php.old": respond(200, "<?php\nreturn ['secret' => 's3cr3t', 'debug' => true];\n", { "content-type": "application/octet-stream" }),
      "GET /dump.sql": respond(200, "-- full dump\nCREATE TABLE users (id int, name text);\nINSERT INTO users VALUES (1,'admin');\n", { "content-type": "application/octet-stream" }),
      "GET /wp-login.php.bak": respond(200, "<html><body><h1>WordPress</h1><p>Please log in to continue. Enter your username and password below.</p><form><input type=password></form></body></html>"), // login wall 200 → not a backup
      "GET /composer.json.bak": respond(200, '{"error":"access denied","message":"Forbidden: you do not have permission to view this resource"}'), // deniedish 200 → not a backup
      "GET /admin/index.php.zip": (_h, res) => res.writeHead(302, { location: "/login" }).end(""),                                                // redirect → nothing
      // soft-404 carries a per-request nonce → exact-hash calibration must not be defeated by it
      "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(SOFT.replace("</p>", `</p><input type="hidden" name="csrf" value="${Math.random().toString(36).slice(2)}">`)),
    });
  });
  afterAll(() => srv.close());

  it("keeps real backups; drops nonce-bearing soft-404s, login wall, deniedish 200 and redirects", async () => {
    const out = await tmpOut("bf-");
    const r = await runCommand("dir-fuzz", [out], { preset: "backups", base: srv.url, targets: "index.php,config.php,dump.sql,wp-login.php,composer.json,admin/index.php" });
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as { probed: number; found: { url: string; status: number; contentType: string }[] };
    expect(j.probed).toBeGreaterThan(60);
    const paths = j.found.map((f) => new URL(f.url).pathname).sort();
    expect(paths).toEqual(["/config.php.old", "/dump.sql", "/index.php.bak"]);
    expect(j.found.every((f) => f.status === 200)).toBe(true);
  });

  it("hard-404 origin: only the real backup is reported", async () => {
    const s2 = await mockServer({
      "GET /www.zip": respond(200, "PK\u0003\u0004 archive bytes", { "content-type": "application/zip" }),
      "*": respond(404, "<html><body><h1>404</h1><p>The resource you are looking for has been removed or is temporarily unavailable.</p></body></html>"),
    });
    const out = await tmpOut("bf2-");
    const r = await runCommand("dir-fuzz", [out], { preset: "backups", base: s2.url, targets: "index.php" });
    await rmOut(out); await s2.close();
    expect(r.code).toBe(0);
    const j = r.json as { found: { url: string }[] };
    expect(j.found.map((f) => new URL(f.url).pathname)).toEqual(["/www.zip"]);
  });

  it("usage → exit 2", async () => {
    expect((await runCommand("dir-fuzz", ["/tmp/x-never"], { preset: "backups" })).code).toBe(2);
  });
});
