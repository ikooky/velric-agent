import { describe, it, expect } from "vitest";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { mockServer, runCommand, tmpOut, rmOut } from "./helpers.js";

// redirect-traverse: Location-header analysis (module rule) + traversal content oracle
// (module signature) with the SPA-fallback exclusion done by core/verdict soft-404 instead of length frequency.
describe("redirect-traverse", () => {
  const PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\nbin:x:2:2:bin:/bin:/usr/sbin/nologin\nwww-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n";
  const LISTING = `<html><body><h1>Index of /files</h1><table>${"<tr><td><a href=\"doc.pdf\">doc.pdf</a></td><td>2026-01-01</td><td>182K</td></tr>".repeat(25)}</table></body></html>`;
  const FALLBACK = "<html><body><h1>Not found</h1><p>The page you requested does not exist. Please check the address and try again, or return to the home page. If you followed a link here it may be outdated; use the search box above to find what you were looking for, or contact the administrator if the problem persists.</p></body></html>";
  const run = async (routes: Parameters<typeof mockServer>[0], flags: Record<string, string | boolean> = {}) => {
    const srv = await mockServer(routes);
    const out = await tmpOut("rt-");
    try { return { r: await runCommand("redirect-traverse", [`${srv.url}/go`, out], flags) }; }
    finally { await rmOut(out); await srv.close(); }
  };

  it("open redirect: Location host = canary → redirects-external (finding); internal Location → redirects-internal; 200 → no-redirect", async () => {
    const { r } = await run({
      "GET /go": (h, res) => {
        const q = new URLSearchParams(h.query.replace(/^\?/, ""));
        const next = q.get("next") ?? "";
        if (next.startsWith("https://redirect-probe.example") || next.startsWith("//redirect-probe.example")) return res.writeHead(302, { location: next }).end();
        if (next) return res.writeHead(302, { location: `/safe?to=${encodeURIComponent(next)}` }).end(); // rewritten to internal → not a finding
        return res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Go</h1><p>Choose a destination to continue. This page lists the destinations you may navigate to; pick one from the list below and press continue.</p></body></html>");
      },
      "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(FALLBACK),
    }, { params: "next" });
    expect(r.code).toBe(0);
    const findings = (r.json as { redirectFindings: { payload: string; verdict: string; location: string }[] }).redirectFindings;
    expect(findings.map((f) => f.payload).sort()).toEqual(["//redirect-probe.example/x", "https://redirect-probe.example/x"]);
    expect(findings.every((f) => f.verdict === "redirects-external")).toBe(true);
    expect((r.json as { externalRedirects: number }).externalRedirects).toBe(2);
  });

  it("traversal: passwd / package.json content → etcdLike hits recorded per encoding", async () => {
    const srv = await mockServer({
      "GET /download": (h, res) => {
        const q = new URLSearchParams(h.query.replace(/^\?/, ""));
        const f = q.get("file") ?? "";
        // App decodes repeatedly (the bug): match the payload after up to three decodes.
        const dec = [f]; for (let i = 0; i < 2; i++) { try { dec.push(decodeURIComponent(dec[dec.length - 1]!)); } catch { break; } }
        if (dec.some((d) => d.includes("../../etc/passwd"))) return res.writeHead(200, { "content-type": "text/plain" }).end(PASSWD);
        if (f === "package.json") return res.writeHead(200, { "content-type": "application/json" }).end('{"name":"srv","version":"1.0.0","main":"index.js","scripts":{"start":"node index.js"},"dependencies":{"express":"^4"}}');
        if (f.startsWith("package.json%2500")) return res.writeHead(200, { "content-type": "application/json" }).end('{"name":"srv","main":"index.js"}');
        return res.writeHead(404, { "content-type": "text/html" }).end(FALLBACK);
      },
      "*": (_h, res) => res.writeHead(404, { "content-type": "text/html" }).end(FALLBACK),
    });
    const out = await tmpOut("rt2-");
    const r = await runCommand("redirect-traverse", [`${srv.url}/download`, out], { params: "file" });
    const art = JSON.parse(await readFile(join(out, "traversal_cases.json"), "utf8")) as { cases: { encoding: string; etcdLike: boolean }[] };
    await rmOut(out); await srv.close();
    expect(r.code).toBe(0);
    const enc = Object.fromEntries(art.cases.map((c) => [c.encoding, c.etcdLike]));
    expect(enc["plain"]).toBe(true);
    expect(enc["url-encoded"]).toBe(true);
    expect(enc["double-encoded"]).toBe(true);
    expect(enc["null-suffix-md"]).toBe(true);
    expect(enc["dot-bak"]).toBe(false);
    expect((r.json as { traversalHits: number }).traversalHits).toBeGreaterThanOrEqual(4);
  });

  it("traversal: SPA fallback (200 for every encoding) is not a hit — the fallback is the calibrated soft-404, not a length vote", async () => {
    const { r } = await run({ "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(LISTING) }, { params: "file" });
    expect((r.json as { traversalHits: number }).traversalHits).toBe(0);
  });

  it("traversal: a 500 error page whose body carries 'www-data:' in a stack trace is not a hit (judge: error)", async () => {
    const { r } = await run({
      "GET /go": (h, res) => {
        const q = new URLSearchParams(h.query.replace(/^\?/, ""));
        if ((q.get("file") ?? "").includes("etc/passwd")) return res.writeHead(500, { "content-type": "text/html" }).end("<html><body><h1>500</h1><pre>Error: ENOENT\n    at Object.&lt;anonymous&gt; (C:\\app\\server.js:12:3)\nconfig &quot;main&quot;: index.js\nwww-data: cannot read\n</pre></body></html>");
        return res.writeHead(200, { "content-type": "text/html" }).end(LISTING);
      },
      "*": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end(LISTING),
    }, { params: "file" });
    expect((r.json as { traversalHits: number }).traversalHits).toBe(0);
  });

  it("usage error → exit 2", async () => {
    const r = await runCommand("redirect-traverse", ["x"], {});
    expect(r.code).toBe(2);
  });
});
