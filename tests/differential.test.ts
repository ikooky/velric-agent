import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { differential, type Variant } from "../src/strategies/differential.js";
import { readJsonIf } from "../src/core/artifacts.js";
import { join } from "node:path";
import { mockServer, tmpOut, rmOut, respond, type MockServer } from "./helpers.js";

const setParam = (k: string, v: string): Variant["mutate"] => (s) => { const u = new URL(s.url); u.searchParams.set(k, v); return { ...s, url: u.toString() }; };

describe("strategies/differential", () => {
  let srv: MockServer; let out: string;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /search": (h, res) => {
        const q = new URL(h.path + h.query, "http://x").searchParams;
        if (q.get("q") === "'") { res.writeHead(500, { "content-type": "text/html" }).end("<html><body>SQL syntax error near '''</body></html>"); return; }
        if (q.get("q") === "zzq-marker") { res.writeHead(200).end("<html><body>results for zzq-marker: 3 items with text about the thing you searched, each with a full description paragraph</body></html>"); return; }
        res.writeHead(200, { "content-type": "text/html" }).end(`<html><body><h1>Search</h1><p>results page with ten rows of data for query ${q.get("q") ?? ""}, showing every matching record in the catalogue with its description and price</p><ul>${"<li>product item with a long descriptive title and a price tag</li>".repeat(12)}</ul><footer>catalogue footer with contact information and links to the help centre, privacy policy and terms of service</footer></body></html>`);
      },
      "GET /admin": (h, res) => { if (h.headers["x-role"] === "admin") res.writeHead(200, { "content-type": "text/html" }).end("<html><body><table>" + "<tr><td>user account number one with email and role</td><td>admin</td><td>active since 2024</td></tr>".repeat(12) + "</table>admin panel data with user list and settings overview</body></html>"); else res.writeHead(403).end("<h1>403</h1>"); },
      "GET /login": respond(200, "<html><body>Please sign in to continue</body></html>"),
      "GET /waf": (_h, res) => res.writeHead(403, { server: "cloudflare" }).end("<title>Attention Required! | Cloudflare</title>"),
    });
    out = await tmpOut("diff-");
  });
  afterAll(async () => { await rmOut(out); await srv.close(); });

  it("baseline + variants; no oracle → finding = verdict hit; cases carry verdict", async () => {
    const r = await differential({ url: `${srv.url}/search?q=hello` }, [
      { name: "same", mutate: (s) => s },
      { name: "other", mutate: setParam("q", "world") },
    ], { outputRoot: out, artifactName: "d1.json" });
    expect(r.baseline?.status).toBe(200);
    expect(r.cases.map((c) => c.variant)).toEqual(["same", "other"]);
    expect(r.cases[0]!.verdict).toMatchObject({ kind: "miss", reason: "same-as-baseline" });
    expect(r.cases[1]!.verdict.kind).toBe("hit");
    expect(r.findings.map((c) => c.variant)).toEqual(["other"]);
  });

  it("module oracle runs only on admissible responses; a 5xx with the signature is a hit when oracleOnAny", async () => {
    const errSig = /SQL syntax error/;
    const r = await differential({ url: `${srv.url}/search?q=hello` }, [
      { name: "quote", mutate: setParam("q", "'") },
      { name: "plain", mutate: setParam("q", "world") },
    ], { outputRoot: out, artifactName: "d2.json", oracle: ({ response }) => ({ hit: errSig.test(response.body), note: "error-signature:sql" }), oracleOnAny: true });
    const quote = r.cases.find((c) => c.variant === "quote")!;
    expect(quote.status).toBe(500);
    expect(quote.verdict).toMatchObject({ kind: "miss", reason: "error" }); // judge: 5xx is not evidence on its own
    expect(quote.finding).toBe(true); // but the module's signature oracle decides
    expect(quote.note).toBe("error-signature:sql");
    expect(r.findings.map((c) => c.variant)).toEqual(["quote"]);
  });

  it("login wall / WAF / redirect responses never reach the oracle", async () => {
    const seen: string[] = [];
    const r = await differential({ url: `${srv.url}/search?q=hello` }, [
      { name: "to-login", mutate: (s) => ({ ...s, url: `${srv.url}/login` }) },
      { name: "to-waf", mutate: (s) => ({ ...s, url: `${srv.url}/waf` }) },
    ], { outputRoot: out, artifactName: "d3.json", oracle: ({ response }) => { seen.push(response.body.slice(0, 10)); return true; } });
    expect(seen).toEqual([]);
    expect(r.cases.map((c) => (c.verdict as { reason: string }).reason)).toEqual(["login-page", "waf-blocked"]);
    expect(r.findings).toEqual([]);
  });

  it("identity is carried from the spec; a variant may override it (anonymous baseline → admin header = hit)", async () => {
    const admin: Variant = { name: "x-role-admin", mutate: (s) => ({ ...s, identity: { kind: "header", value: "X-Role: admin" } }) };
    const r = await differential({ url: `${srv.url}/admin` }, [admin], { outputRoot: out, artifactName: "d4.json" });
    expect(r.baseline?.status).toBe(403);
    expect(r.cases[0]!.status).toBe(200);
    expect(r.cases[0]!.verdict.kind).toBe("hit");
    expect(srv.hits.at(-1)?.headers["x-role"]).toBe("admin");
    expect(r.findings.map((c) => c.variant)).toEqual(["x-role-admin"]);
  });

  it("artifact contains cases + findings + extra; baseline collected once", async () => {
    const r = await differential({ url: `${srv.url}/search?q=hello` }, [{ name: "a", mutate: setParam("q", "x") }, { name: "b", mutate: setParam("q", "y") }], {
      outputRoot: out, artifactName: "d5.json", extra: (cases) => ({ probed: cases.length, marker: "extra-field" }),
    });
    const doc = await readJsonIf<{ cases: unknown[]; findings: unknown[]; probed: number; marker: string }>(join(out, "d5.json"));
    expect(doc?.cases).toHaveLength(2);
    expect(doc?.probed).toBe(2);
    expect(doc?.marker).toBe("extra-field");
    expect(r.artifact.path.endsWith("d5.json")).toBe(true);
  });
});
