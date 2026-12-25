import { describe, it, expect, afterAll } from "vitest";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer, type RouteHandler } from "./helpers.js";

// idor-deep: three-reference IDOR oracle (owner baseline / anonymous denial / id variants). The
// owner-vs-denied similarity rule, the identity-field evidence and the write-count self-proof stay
// module rules; whether a variant response is real content (not a login page / redirect / WAF block /
// denial-shaped 200 / SPA shell) is decided by core/verdict through strategies/differential.
// Output shape is frozen: { probed, candidates[{url,method,param,location,original,variant,
// originalStatus,variantStatus,contentDiff,verdict,oracle?,identityEvidence?}], artifacts }.
type Verdict = "idor-suspect" | "idor-confirmed" | "idor-confirmed-identity" | "idor-confirmed-write" | "public-or-unprotected" | "same-response" | "not-found" | "denied" | "skip";
type Candidate = { url: string; method: string; param: string; location: string; original: string; variant: string; originalStatus: number; variantStatus: number; contentDiff: boolean; verdict: Verdict; oracle?: { simOwner: number; simDenied: number }; identityEvidence?: string };
type Out = { probed: number; candidates: Candidate[]; artifacts: { path: string; bytes: number }[] };

const started: MockServer[] = [];
const server = async (routes: Record<string, RouteHandler>): Promise<MockServer> => { const s = await mockServer(routes); started.push(s); return s; };
afterAll(async () => { for (const s of started.splice(0)) await s.close(); });

const EP = (path: string, field = "id", loc = "query"): string => JSON.stringify([{ method: "GET", path, fields: [{ name: field, in: loc }] }]);
const run = async (routes: Record<string, RouteHandler>, flags: Record<string, string | boolean>) => {
  const srv = await server(routes);
  const out = await tmpOut("idor-");
  const r = await runCommand("idor-deep", [out], { base: srv.url, ...flags });
  const doc = JSON.parse(await readFile(join(out, "idor_deep.json"), "utf8")) as Out;
  await rmOut(out); await srv.close();
  return { r, doc };
};

// Realistic JSON records (an API answering 2xx with content well over the shell threshold).
const record = (id: number): string => JSON.stringify({
  id, name: `Sample User ${id}`, email: `sample${id}@corp.example`, username: `sample_${id}`,
  team: "billing", role: "member", createdAt: "2026-01-01T00:00:00Z",
  profile: { theme: "dark", locale: "en", notifications: { email: true, push: false } },
  notes: "Account created through the self-service portal. Billing contact is the primary owner of this record and all attached invoices.",
});
const LOGIN_PAGE = "<html><head><title>Sign in</title></head><body><nav>Home Products About Contact Support</nav><h1>Sign in</h1><p>Please enter your credentials to continue. If you have forgotten your password, use the reset link below or contact the helpdesk.</p><form><input name=\"username\"><input name=\"password\" type=\"password\"></form></body></html>";
const DENIED_JSON = JSON.stringify({ error: "access denied", message: "You do not have permission to view this resource. Contact your administrator if you believe this is a mistake." });
const qid = (h: { path: string; query: string }): string => new URL(h.path + h.query, "http://x").searchParams.get("id") ?? "";

describe("idor-deep", () => {
  it("variant id returns another principal's record (distinct email) → idor-confirmed-identity, contentDiff; exit 0", async () => {
    const { r, doc } = await run({
      "GET /api/users": (h, res) => {
        if (!h.headers.cookie) { res.writeHead(403, { "content-type": "application/json" }).end(DENIED_JSON); return; } // anonymous reference: denied
        res.writeHead(200, { "content-type": "application/json" }).end(record(Number(qid(h))));
      },
    }, { endpoints: EP("/api/users?id=1001"), cookie: "sid=owner" });
    expect(r.code).toBe(0);
    expect(doc.probed).toBe(1);
    const hit = doc.candidates.find((c) => c.variant === "1002")!;
    expect(hit.verdict).toBe("idor-confirmed-identity");
    expect(hit.contentDiff).toBe(true);
    expect(hit.identityEvidence).toMatch(/email: sample1001@corp\.example → sample1002@corp\.example/);
    expect(hit.oracle?.simDenied).toBe(0); // no 2xx anonymous reference → the denial is status-only
    expect(hit.originalStatus).toBe(200);
    expect(hit.variantStatus).toBe(200);
    expect(hit.param).toBe("id");
    expect(hit.location).toBe("query");
    expect(doc.candidates.every((c) => c.verdict === "idor-confirmed-identity")).toBe(true);
    expect(doc.candidates.map((c) => c.variant)).toEqual(["1002", "1000", "1"]);
    expect(doc.candidates.every((c) => c.method === "GET")).toBe(true);
  });

  it("same record for every id (id ignored) → same-response, no finding", async () => {
    const { doc } = await run({
      "GET /api/users": (h, res) => { if (!h.headers.cookie) { res.writeHead(403).end(DENIED_JSON); return; } res.writeHead(200, { "content-type": "application/json" }).end(record(1001)); },
    }, { endpoints: EP("/api/users?id=1001"), cookie: "sid=owner" });
    expect(doc.candidates.every((c) => c.verdict === "same-response" && c.contentDiff === false)).toBe(true);
  });

  it("200 login page for a variant is NOT a suspect (judge: login-page → skip), contentDiff false", async () => {
    const { r, doc } = await run({
      "GET /api/users": (h, res) => {
        if (!h.headers.cookie) { res.writeHead(403).end(DENIED_JSON); return; }
        if (qid(h) === "1001") { res.writeHead(200, { "content-type": "application/json" }).end(record(1001)); return; }
        res.writeHead(200, { "content-type": "text/html" }).end(LOGIN_PAGE);
      },
    }, { endpoints: EP("/api/users?id=1001"), cookie: "sid=owner" });
    expect(doc.candidates.length).toBe(3);
    expect(doc.candidates.every((c) => c.verdict === "skip")).toBe(true);
    expect(doc.candidates.every((c) => c.contentDiff === false)).toBe(true);
    expect(doc.candidates.every((c) => c.oracle === undefined)).toBe(true);
    expect(r.code).toBe(1); // every variant skipped → ran, nothing found
  });

  it("200 with a denial-shaped JSON body is 'denied', never a suspect (judge: deniedish-200)", async () => {
    const { doc } = await run({
      "GET /api/users": (h, res) => {
        if (!h.headers.cookie) { res.writeHead(403).end(DENIED_JSON); return; }
        if (qid(h) === "1001") { res.writeHead(200, { "content-type": "application/json" }).end(record(1001)); return; }
        res.writeHead(200, { "content-type": "application/json" }).end(DENIED_JSON);
      },
    }, { endpoints: EP("/api/users?id=1001"), cookie: "sid=owner" });
    expect(doc.candidates.length).toBe(3);
    expect(doc.candidates.every((c) => c.verdict === "denied")).toBe(true);
    expect(doc.candidates.every((c) => c.contentDiff === false)).toBe(true);
  });

  it("200 SPA shell for a variant is 'skip' (judge: shell-page)", async () => {
    const { doc } = await run({
      "GET /api/users": (h, res) => {
        if (!h.headers.cookie) { res.writeHead(403).end(DENIED_JSON); return; }
        if (qid(h) === "1001") { res.writeHead(200, { "content-type": "application/json" }).end(record(1001)); return; }
        res.writeHead(200, { "content-type": "text/html" }).end("<html><body><div id=\"root\"></div><script src=\"/app.js\"></script></body></html>");
      },
    }, { endpoints: EP("/api/users?id=1001"), cookie: "sid=owner" });
    expect(doc.candidates.every((c) => c.verdict === "skip" && c.contentDiff === false)).toBe(true);
  });

  it("variant ≈ anonymous reference → public-or-unprotected (not IDOR)", async () => {
    const { doc } = await run({
      "GET /api/users": (h, res) => res.writeHead(200, { "content-type": "application/json" }).end(record(Number(qid(h)))), // public: no auth at all
    }, { endpoints: EP("/api/users?id=1001"), cookie: "sid=owner" });
    const v = doc.candidates.find((c) => c.variant === "1002")!;
    expect(v.verdict).toBe("public-or-unprotected");
    expect(v.oracle?.simDenied).toBeGreaterThan(0.9);
    expect(v.contentDiff).toBe(false);
    expect(doc.candidates.every((c) => c.verdict === "public-or-unprotected")).toBe(true);
  });

  it("302 to the login page for a variant → skip (judge: login-redirect)", async () => {
    const { doc } = await run({
      "GET /api/users": (h, res) => {
        if (!h.headers.cookie) { res.writeHead(403).end(DENIED_JSON); return; }
        if (qid(h) === "1001") { res.writeHead(200, { "content-type": "application/json" }).end(record(1001)); return; }
        res.writeHead(302, { location: "/login" }).end();
      },
    }, { endpoints: EP("/api/users?id=1001"), cookie: "sid=owner" });
    expect(doc.candidates.every((c) => c.verdict === "skip")).toBe(true);
  });

  it("404 for a variant → not-found; 403 → denied (status-only verdicts kept)", async () => {
    const srv = await server({
      "GET /api/users": (h, res) => {
        if (!h.headers.cookie) { res.writeHead(403).end(DENIED_JSON); return; }
        const id = qid(h);
        if (id === "1001") { res.writeHead(200, { "content-type": "application/json" }).end(record(1001)); return; }
        if (id === "1002") { res.writeHead(404, { "content-type": "application/json" }).end(JSON.stringify({ error: "no such user" })); return; }
        if (id === "1000") { res.writeHead(403, { "content-type": "application/json" }).end(DENIED_JSON); return; }
        res.writeHead(200, { "content-type": "application/json" }).end(record(7));
      },
    });
    const out = await tmpOut("idor-");
    await runCommand("idor-deep", [out], { base: srv.url, endpoints: EP("/api/users?id=1001"), cookie: "sid=owner", ids: "7" });
    const doc = JSON.parse(await readFile(join(out, "idor_deep.json"), "utf8")) as Out;
    await rmOut(out); await srv.close();
    expect(doc.candidates.find((c) => c.variant === "1002")?.verdict).toBe("not-found");
    expect(doc.candidates.find((c) => c.variant === "1002")?.contentDiff).toBe(false);
    expect(doc.candidates.find((c) => c.variant === "1000")?.verdict).toBe("denied");
    // --ids a,b: attacker-visible object ids are swapped in as extra variants
    expect(doc.candidates.find((c) => c.variant === "7")?.verdict).toBe("idor-confirmed-identity");
  });

  it("WAF block page on a variant (403 cloudflare) → skip, never 'denied' (judge: waf-blocked)", async () => {
    const { doc } = await run({
      "GET /api/users": (h, res) => {
        if (!h.headers.cookie) { res.writeHead(403).end(DENIED_JSON); return; }
        if (qid(h) === "1001") { res.writeHead(200, { "content-type": "application/json" }).end(record(1001)); return; }
        res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Sorry, you have been blocked</h1><p>cf-ray: 9f2a11</p></body></html>");
      },
    }, { endpoints: EP("/api/users?id=1001"), cookie: "sid=owner" });
    expect(doc.candidates.every((c) => c.verdict === "skip")).toBe(true);
  });

  it("--write: PATCH answers {modified:1} → idor-confirmed-write (server write-count self-proof); 403 → denied", async () => {
    const { doc } = await run({
      "PATCH /api/users": (h, res) => {
        if (qid(h) === "1002") { res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ modified: 1, ok: 1 })); return; }
        res.writeHead(403, { "content-type": "application/json" }).end(DENIED_JSON);
      },
      "GET *": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(record(1001)),
    }, { endpoints: EP("/api/users?id=1001"), write: true });
    const w = doc.candidates.find((c) => c.variant === "1002")!;
    expect(w.verdict).toBe("idor-confirmed-write");
    expect(w.contentDiff).toBe(true);
    expect(w.method).toBe("PATCH");
    expect(w.originalStatus).toBe(200);
    expect(doc.candidates.find((c) => c.variant === "1000")?.verdict).toBe("denied");
    expect(doc.candidates.map((c) => c.variant)).toEqual(["1002", "1000", "1"]);
    expect(doc.candidates.every((c) => c.method === "PATCH")).toBe(true);
  });

  it("path-segment ids are swapped too (/api/orders/<n>); body ids skipped on mutating methods without --write", async () => {
    const { doc } = await run({
      "GET /api/orders/5001": (h, res) => { if (!h.headers.cookie) { res.writeHead(403).end(DENIED_JSON); return; } res.writeHead(200, { "content-type": "application/json" }).end(record(5001)); },
      "GET /api/orders/5002": (h, res) => { if (!h.headers.cookie) { res.writeHead(403).end(DENIED_JSON); return; } res.writeHead(200, { "content-type": "application/json" }).end(record(5002)); },
      "GET *": (_h, res) => res.writeHead(403).end(DENIED_JSON),
    }, { endpoints: JSON.stringify([
      { method: "GET", path: "/api/orders/5001", fields: [] },
      { method: "PATCH", path: "/api/orders", fields: [{ name: "id", in: "body" }] },
    ]), cookie: "sid=owner" });
    expect(doc.probed).toBe(2);
    const p = doc.candidates.find((c) => c.location === "path")!;
    expect(p.param).toBe("segment:5001");
    expect(p.original).toBe("5001");
    expect(p.verdict).toBe("idor-confirmed-identity");
    expect(p.url).toContain("/api/orders/5002");
    expect(doc.candidates.every((c) => c.location === "path")).toBe(true); // PATCH body id skipped (state-change gate)
  });

  it("usage: missing endpoints → exit 2", async () => {
    const r = await runCommand("idor-deep", ["x"], {});
    expect(r.code).toBe(2);
  });
});
