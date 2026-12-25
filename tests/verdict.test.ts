import { describe, expect, it } from "vitest";
import { judge, classifyResponse, LOGIN_MARKERS, type Response, type Baseline } from "../src/core/verdict.js";
import { softBaseline, unchangedBaseline, dualBaseline, type FetchLike } from "../src/core/baseline.js";

// ---- fixtures -----------------------------------------------------------------
const R = (o: Partial<Response> & { status: number; body?: string }): Response => ({
  body: "", bytes: 0, contentType: "text/html", headers: {}, finalUrl: undefined, complete: true, ...o,
  bytes: o.bytes ?? (o.body ?? "").length,
});
// Distinct filler alphabets so char-similarity separates the fixtures.
const WORDS = ["alpha","bravo","charlie","delta","echo","foxtrot","golf","hotel","india","juliet","kilo","lima"];
const fill = (seed: string, n: number): string => Array.from({ length: n }, (_, i) => `<p>${seed}${i.toString(36)} ${WORDS[i % 12]} record number ${i} with some descriptive text</p>`).join("");
const html = (seed: string, n: number, marker = ""): string => `<html><body>${fill(seed, n)}${marker}</body></html>`;

const denied = R({ status: 403, body: html("d", 50, "<h1>403</h1>") });
const SOFT_MARK = "The page you requested does not exist. Please check the address and try again, or return to the home page."; 
const soft = R({ status: 200, body: html("s", 40, SOFT_MARK) });
const good = R({ status: 200, body: html("g", 400, "<table>" + "<tr><td>row</td></tr>".repeat(12) + "</table>") });

const base: Baseline = { denied, soft, unchanged: denied };

describe("judge — login redirect is never access", () => {
  it("302 → /login with 200 landing page = miss(login-redirect), not hit", () => {
    const r = R({ status: 302, body: "", headers: { location: "/login" } });
    expect(judge(base, r).kind).toBe("miss");
    expect(judge(base, r)).toMatchObject({ reason: "login-redirect" });
  });
  it("followed redirect that landed on login (finalUrl differs) = miss", () => {
    const r = R({ status: 200, body: html("l", 100, "Sign in"), url: "https://h/admin", finalUrl: "https://h/login" });
    const v = judge(base, r, { requestedPath: "/admin" });
    expect(v).toMatchObject({ kind: "miss", reason: "login-redirect" });
  });
  it("200 whose body is login-ish even without redirect = miss(login-page)", () => {
    const r = R({ status: 200, body: html("l", 20, "Please log in to continue") });
    expect(judge(base, r)).toMatchObject({ kind: "miss", reason: "login-page" });
  });
});

describe("judge — soft-404 calibration", () => {
  it("candidate ≈ soft-404 page (sim≥0.98) = miss(soft-404)", () => {
    const r = R({ status: 200, body: html("s", 40, SOFT_MARK) });
    expect(judge(base, r)).toMatchObject({ kind: "miss", reason: "soft-404" });
  });
  it("candidate matches soft-404 BUT is 1.5× larger and not login → not soft (hit)", () => {
    const r = R({ status: 200, body: html("s", 40, SOFT_MARK) + html("g", 60, "real data") });
    expect(judge(base, r).kind).toBe("hit");
  });
  it("no soft baseline → soft-404 rule is skipped, not assumed", () => {
    const r = R({ status: 200, body: html("s", 40, SOFT_MARK) });
    expect(judge({ denied, unchanged: denied }, r).kind).toBe("hit");
  });
});

describe("judge — denied-ish 200 and shell pages", () => {
  it("200 with 'access denied' body = miss(deniedish-200)", () => {
    const r = R({ status: 200, body: html("d", 5, "Access denied for this resource") });
    expect(judge(base, r)).toMatchObject({ kind: "miss", reason: "deniedish-200" });
  });
  it("200 HTML listing shell: <table> present, >3000B, ≤2 <td> = miss(shell-page)", () => {
    const r = R({ status: 200, body: html("x", 500, "<table><thead><tr><th>Name</th></tr></thead><tbody></tbody></table>"), contentType: "text/html" });
    expect(judge(base, r)).toMatchObject({ kind: "miss", reason: "shell-page" });
  });
  it("200 HTML with many <td> is NOT a shell", () => {
    const r = R({ status: 200, body: `<table>${"<tr><td>user account row with data</td></tr>".repeat(20)}</table>` });
    expect(judge(base, r).kind).toBe("hit");
  });
  it("200 tiny/<800B or markup-skeleton = miss(shell-page) (SPA index rule)", () => {
    expect(judge(base, R({ status: 200, body: "<div id=root></div>" }))).toMatchObject({ reason: "shell-page" });
    expect(judge(base, R({ status: 200, body: html("g", 400, "<table>" + "<tr><td>1</td></tr>".repeat(10) + "</table>") })).kind).toBe("hit");
  });
  it("a FILE served with a non-HTML content type is never a shell, even when it starts with '<' (php/xml source)", () => {
    // "<?php …" starts with '<': the leading-'<' sniff must defer to an explicit file type.
    const php = "<?php\ndefine('DB_HOST', 'db.internal');\n$cfg = array('user' => 'app');\n";
    expect(judge(base, R({ status: 200, body: php, contentType: "application/octet-stream" }))).toMatchObject({ kind: "hit" });
    expect(judge(base, R({ status: 200, body: php, contentType: "text/x-php" }))).toMatchObject({ kind: "hit" });
    expect(judge(base, R({ status: 200, body: "<xml><config/></xml>", contentType: "application/xml" }))).toMatchObject({ kind: "hit" });
    // but a server that labels a skeleton page text/html (or sends no type) is still a shell
    expect(judge(base, R({ status: 200, body: "<div id=root></div>", contentType: "text/html; charset=utf-8" }))).toMatchObject({ reason: "shell-page" });
    expect(judge(base, R({ status: 200, body: "<div id=root></div>", contentType: "" }))).toMatchObject({ reason: "shell-page" });
  });
});

describe("judge — same as baseline / WAF / errors", () => {
  it("2xx identical to the UNCHANGED (authenticated) baseline = miss(same-as-baseline); 403 identical to denial = miss(denied)", () => {
    expect(judge({ ...base, unchanged: good }, good)).toMatchObject({ reason: "same-as-baseline" });
    expect(judge(base, R({ status: 403, body: html("d", 50, "<h1>403</h1>") }))).toMatchObject({ reason: "denied" });
  });
  it("403 with WAF signature in body = miss(waf-blocked) and names the WAF", () => {
    const r = R({ status: 403, body: "<title>Attention Required! | Cloudflare</title>", headers: { server: "cloudflare" } });
    expect(judge(base, r)).toMatchObject({ kind: "miss", reason: "waf-blocked" });
    expect((judge(base, r) as { waf?: string }).waf).toBe("cloudflare");
  });
  it("status 0 / incomplete = miss(error)", () => {
    expect(judge(base, R({ status: 0, complete: false }))).toMatchObject({ reason: "error" });
    expect(judge(base, R({ status: 200, truncated: true }))).toMatchObject({ reason: "error" });
  });
  it("401/403 = miss(denied), 3xx without login marker = miss(redirect), 5xx = miss(error)", () => {
    expect(judge(base, R({ status: 401, body: "nope" }))).toMatchObject({ reason: "denied" });
    expect(judge(base, R({ status: 302, headers: { location: "/elsewhere" } }))).toMatchObject({ reason: "redirect" });
    expect(judge(base, R({ status: 500, body: "oops" }))).toMatchObject({ reason: "error" });
  });
});

describe("judge — hits", () => {
  it("200 with real content different from denial = hit confirmed", () => {
    const v = judge(base, good);
    expect(v).toMatchObject({ kind: "hit", confidence: "confirmed" });
    expect((v as { evidence: string }).evidence).toMatch(/200/);
  });
  it("200 partially similar to denial (0.9 > sim > 0.5) = hit probable", () => {
    // Half the page is the denial page, half is new content → 0.5 < sim < 0.9.
    const r = R({ status: 200, body: html("d", 50, "<h1>403</h1>") + html("z", 30, "<h2>extra</h2>") });
    expect(judge(base, r)).toMatchObject({ kind: "hit", confidence: "probable" });
  });
  it("non-2xx 2xx-adjacent? 2xx only", () => {
    expect(judge(base, R({ status: 201, body: html("c", 100, "created") })).kind).toBe("hit");
  });
});

describe("judge — options", () => {
  it("custom similarity threshold", () => {
    const r = R({ status: 200, body: html("s", 40, SOFT_MARK) + "x" });
    expect(judge(base, r, { softThreshold: 0.999 }).kind).toBe("hit");
  });
  it("no soft baseline and no login marker → plain compare", () => {
    expect(judge({ denied, unchanged: denied }, good).kind).toBe("hit");
  });
});

describe("classifyResponse", () => {
  it("maps auth semantics used by credential/2FA commands", () => {
    expect(classifyResponse(R({ status: 200, body: '{"token":"abcdefghijklmnopqrstuvwxyz"}' }), { kind: "login" })).toBe("auth-ok");
    expect(classifyResponse(R({ status: 200, body: "ok", headers: { "set-cookie": "session=abc; Path=/" } }), { kind: "login" })).toBe("auth-ok");
    expect(classifyResponse(R({ status: 401, body: "invalid credentials" }), { kind: "login" })).toBe("bad-cred");
    expect(classifyResponse(R({ status: 429, body: "" }), { kind: "login" })).toBe("rate-limited");
    expect(classifyResponse(R({ status: 200, body: "account locked" }), { kind: "login" })).toBe("locked");
    expect(classifyResponse(R({ status: 200, body: "<div class=captcha>" }), { kind: "login" })).toBe("captcha");
    expect(classifyResponse(R({ status: 200, body: '{"ok":1}' }), { kind: "login" })).toBe("unknown");
  });
});

describe("baseline collectors", () => {
  const mk = (routes: Record<string, Response>): FetchLike => async (url) => {
    const u = new URL(url);
    for (const [k, v] of Object.entries(routes)) if (u.pathname.includes(k)) return v;
    return routes["*"] ?? R({ status: 404, body: "nf" });
  };
  it("softBaseline: random probes converge to a stable signature; non-stable → undefined", async () => {
    const stable = await softBaseline("https://h.example/", { fetch: async () => R({ status: 200, body: html("s", 40, SOFT_MARK) }), probes: 3 });
    expect(stable?.status).toBe(200);
    const flaky = await softBaseline("https://h.example/", { fetch: async (url) => R({ status: 200, body: `page ${url.slice(-8)} ${Math.random()}` }), probes: 3 });
    expect(flaky).toBeUndefined();
  });
  it("unchangedBaseline: known protected URL", async () => {
    const b = await unchangedBaseline("https://h.example/admin", { fetch: mk({ "/admin": denied }) });
    expect(b.status).toBe(403);
  });
  it("dualBaseline: known-good + random for enumeration oracles", async () => {
    const b = await dualBaseline(() => Promise.resolve(R({ status: 401, body: "wrong pass" })), () => Promise.resolve(R({ status: 404, body: "no such user" })));
    expect(b.known.status).toBe(401);
    expect(b.random.status).toBe(404);
    expect(b.oracle).toBe("status");
  });
});
