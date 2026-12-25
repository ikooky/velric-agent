import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, respond, type MockServer } from "./helpers.js";

// nuclei-lite: core/verdict pre-filters every response BEFORE template words/regexes are consulted.
const SOFT = "<html><body><h1>Not Found</h1><p>The page you requested does not exist. Please check the address and try again, or return to the home page to browse the available content.</p></body></html>";

describe("nuclei-lite", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /.git/config": respond(200, "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n[remote \"origin\"]\n\turl = git@example.invalid:app.git\n", { "content-type": "text/plain" }),
      "GET /login": respond(200, "<html><body><h1>Sign in</h1><p>Welcome to the Jenkins continuous integration server. Please log in to continue with your username and password to access the dashboard and build jobs.</p><form><input type=password></form></body></html>"), // login wall that mentions the product → never a template hit
      "GET /nacos/": respond(200, "<html><head><title>Nacos</title></head><body><div id=root></div><script src=\"/nacos/console-ui.abc123.js\"></script></body></html>"), // SPA shell → never a hit
      "GET /": respond(200, "<html><body><h1>Company Portal</h1><p>Welcome to the internal company portal. Here you find news, documents and links to the business applications you use every day, together with the team directory and the support desk.</p></body></html>"),
      "*": respond(200, SOFT),
    });
  });
  afterAll(() => srv.close());

  it("real template matches are kept; login wall, shell and soft-404 never match; exit 0", async () => {
    const out = await tmpOut("nl-");
    const r = await runCommand("nuclei-lite", [srv.url, out], {});
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as { scanned: number; matched: { id: string; url: string; evidence: string }[] };
    expect(j.scanned).toBeGreaterThan(10);
    expect(j.matched.map((m) => m.id)).toEqual(["git-config"]);
    expect(j.matched[0]!.url).toBe(`${srv.url}/.git/config`);
    expect(j.matched[0]!.evidence).toBe("\\[core\\]"); // frozen: the matching regex/word is reported verbatim
  });

  it("hard-404 origin: only the directory listing matches", async () => {
    const s2 = await mockServer({
      "GET /uploads/": respond(200, "<html><head><title>Index of /uploads</title></head><body><h1>Index of /uploads</h1><hr><table><tr><th valign=\"top\"><img src=\"/icons/blank.gif\" alt=\"[ICO]\"></th><th><a href=\"?C=N;O=D\">Name</a></th><th><a href=\"?C=M;O=A\">Last modified</a></th><th><a href=\"?C=S;O=A\">Size</a></th><th><a href=\"?C=D;O=A\">Description</a></th></tr><tr><th colspan=\"5\"><hr></th></tr>" + Array.from({ length: 12 }, (_, i) => `<tr><td valign=\"top\"><img src=\"/icons/image2.gif\" alt=\"[IMG]\"></td><td><a href=\"screenshot-${i}.png\">screenshot-${i}.png</a></td><td align=\"right\">2024-01-${String(i + 1).padStart(2, "0")} 10:00  </td><td align=\"right\">${1200 + i * 37}</td><td>&nbsp;</td></tr>`).join("") + "<tr><th colspan=\"5\"><hr></th></tr></table><address>Apache/2.4.58 (Unix) Server at uploads.internal Port 80</address></body></html>"),
      "*": respond(404, "<html><body><h1>404</h1><p>The resource you are looking for has been removed or is temporarily unavailable.</p></body></html>"),
    });
    const out = await tmpOut("nl2-");
    const r = await runCommand("nuclei-lite", [s2.url, out], {});
    await rmOut(out); await s2.close();
    expect(r.code).toBe(0);
    const j = r.json as { matched: { id: string }[] };
    expect(j.matched.map((m) => m.id)).toEqual(["exposed-ds-dir"]);
  });

  it("WAF in front answering 200 block pages that contain template words → no matches, exit 1", async () => {
    const s3 = await mockServer({ "*": (_h, res) => res.writeHead(200, { server: "cloudflare" }).end("<html><body><h1>Attention Required</h1><p>This request was blocked by the security rules. If you are a Jenkins administrator please log in to the Cloudflare dashboard to review. grafana kibana nacos swagger</p></body></html>") });
    const out = await tmpOut("nl3-");
    const r = await runCommand("nuclei-lite", [s3.url, out], {});
    await rmOut(out); await s3.close();
    expect(r.code).toBe(1);
    expect((r.json as { matched: unknown[] }).matched).toEqual([]);
  });

  it("usage → exit 2", async () => {
    expect((await runCommand("nuclei-lite", [srv.url], {})).code).toBe(2);
  });
});
