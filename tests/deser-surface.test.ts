import { describe, it, expect, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer, type RouteHandler } from "./helpers.js";

// deser-surface: the parser-error signature, the 500-vs-clean-baseline oracle and the sim<0.9 "parsed"
// rule stay module-local; whether a response is real content (not a login wall, WAF block, soft-404)
// is decided by core/verdict. Output shape (DeserVerdict) frozen.
const page = (inner: string): string => `<html><head><title>Acme Reports</title></head><body><nav>${"Home Reports Exports Settings Support ".repeat(6)}</nav>${inner}<footer>© Acme Corp. All rights reserved. Address: 12 Harbour Road, Floor 3.</footer></body></html>`;
const report = (id: string): string => page(`<h1>Report ${id}</h1><p>Quarterly revenue by region, with month-over-month deltas and a rolling twelve-month view. Export as CSV or PDF from the toolbar above.</p><table><tr><td>EMEA</td><td>1.2M</td></tr><tr><td>APAC</td><td>0.9M</td></tr><tr><td>AMER</td><td>1.7M</td></tr></table>`);
const LOGIN = page(`<h1>Sign in</h1><p>Please enter your credentials to continue.</p><form><input name="username"><input name="password" type="password"></form>`);
const NOT_FOUND = page(`<h1>Not found</h1><p>The page you requested does not exist. Please check the address and try again.</p>`);
const TRACE = page(`<h1>Server Error</h1><pre>java.io.InvalidClassException: java.util.HashMap; local class incompatible: stream classdesc serialVersionUID = -5024717719631980557, local class serialVersionUID = 3634973567619770451
	at java.io.ObjectInputStream.readNonProxyDesc(ObjectInputStream.java:1927)
	at java.util.HashMap.readObject(HashMap.java:1492)</pre>`);

const started: MockServer[] = [];
const server = async (routes: Record<string, RouteHandler>): Promise<MockServer> => { const s = await mockServer(routes); started.push(s); return s; };
afterAll(async () => { for (const s of started.splice(0)) await s.close(); });

type Probe = { carrier: string; format: string; status: number; verdict: string; evidence: string };
type Out = { passive: unknown[]; viewState: { present: boolean; mac: boolean; eventValidation: boolean }; probes: Probe[]; exploitable: Probe[] };

describe("deser-surface", () => {
  it("Java payload trips the stream parser (500 + ObjectInputStream trace), others rejected → exploitable, exit 0", async () => {
    const srv = await server({
      "GET /report": (h, res) => {
        const id = new URLSearchParams(h.query).get("id") ?? "";
        if (/^rO0AB/.test(id)) { res.writeHead(500, { "content-type": "text/html" }).end(TRACE); return; }
        res.writeHead(200, { "content-type": "text/html" }).end(report(id));
      },
    });
    const out = await tmpOut("deser-");
    const r = await runCommand("deser-surface", [`${srv.url}/report?id=q3`, out], { params: "id" });
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as Out;
    expect(j.probes).toHaveLength(4);
    expect(j.exploitable).toHaveLength(1);
    expect(j.exploitable[0]!.format).toBe("java");
    expect(j.exploitable[0]!.verdict).toBe("reaches-deserializer");
    expect(j.probes.filter((p) => p.format !== "java").every((p) => p.verdict === "rejected")).toBe(true);
  });

  it("a 500 that is a WAF block page on the payload is not 'reaches-deserializer', exit 1", async () => {
    const srv = await server({
      "GET /report": (h, res) => {
        const id = new URLSearchParams(h.query).get("id") ?? "";
        if (/^rO0AB|^O:\d+:|^gASV|!!python/.test(id)) { res.writeHead(503, { server: "cloudflare", "content-type": "text/html" }).end("<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Sorry, you have been blocked</h1><p>The request was blocked by a security rule. cf-ray: 5d6e7f</p></body></html>"); return; }
        res.writeHead(200, { "content-type": "text/html" }).end(report(id));
      },
    });
    const out = await tmpOut("deser2-");
    const r = await runCommand("deser-surface", [`${srv.url}/report?id=q3`, out], { params: "id" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.exploitable).toHaveLength(0);
    expect(j.probes.every((p) => p.verdict !== "reaches-deserializer" && p.verdict !== "parsed")).toBe(true);
  });

  it("login redirect on every request → nothing exploitable, exit 1", async () => {
    const srv = await server({ "*": (_h, res) => res.writeHead(302, { location: "/auth/login" }).end("") });
    const out = await tmpOut("deser3-");
    const r = await runCommand("deser-surface", [`${srv.url}/report?id=q3`, out], { params: "id" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.exploitable).toHaveLength(0);
    expect(j.probes.every((p) => p.verdict === "unknown")).toBe(true);
  });

  it("a login page whose inline script mentions 'constructor'/'prototype' and differs per payload is not a parser hit", async () => {
    const srv = await server({
      "*": (h, res) => res.writeHead(200, { "content-type": "text/html" }).end(LOGIN + `<script>/* pickle-safe yaml.load shim; Object.prototype.constructor patched ${Math.random()} */</script>`),
    });
    const out = await tmpOut("deser4-");
    const r = await runCommand("deser-surface", [`${srv.url}/report?id=q3`, out], { params: "id" });
    await rmOut(out);
    expect(r.code).toBe(1);
    const j = r.json as Out;
    expect(j.exploitable).toHaveLength(0);
    expect(j.probes.every((p) => p.verdict !== "parsed")).toBe(true);
  });

  it("cookie carrier: PHP object payload in the state cookie trips unserialize → exploitable, exit 0", async () => {
    const srv = await server({
      "GET /report": (h, res) => {
        const state = /(?:^|;\s*)state=([^;]*)/.exec(h.headers.cookie ?? "")?.[1] ?? "";
        const v = decodeURIComponent(state);
        if (/^O:\d+:/.test(v)) { res.writeHead(500, { "content-type": "text/html" }).end(page(`<h1>Server Error</h1><pre>PHP Fatal error:  Unserialize(): Error at offset 5 of 32 bytes in /var/www/session.php on line 12; __PHP_Incomplete_Class</pre>`)); return; }
        res.writeHead(200, { "content-type": "text/html" }).end(report("q3"));
      },
    });
    const out = await tmpOut("deser5-");
    const r = await runCommand("deser-surface", [`${srv.url}/report?id=q3`, out], { "cookie-name": "state" });
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as Out;
    expect(j.exploitable).toHaveLength(1);
    expect(j.exploitable[0]!.carrier).toBe("cookie:state");
    expect(j.exploitable[0]!.format).toBe("php");
  });

  it("usage: missing args → exit 2", async () => {
    const r = await runCommand("deser-surface", [], {});
    expect(r.code).toBe(2);
  });
});
