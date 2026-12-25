import { describe, it, expect } from "vitest";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { mockServer, runCommand, tmpOut, rmOut } from "./helpers.js";

// role-escalate: role-field injection differential; response acceptance is judged by core/verdict,
// the echo-type control and the rejection-wording regex stay module rules. Output shape is frozen.
type Finding = { field: string; value: string; status: number; evidence: string };
type RoleCase = { field: string; value: string; status: number; accepted: boolean; sim: number };
const run = async (routes: Parameters<typeof mockServer>[0], flags: Record<string, string | boolean>) => {
  const srv = await mockServer(routes);
  const out = await tmpOut("re-");
  const r = await runCommand("role-escalate", [`${srv.url}/api/users`, out], flags);
  const cases = JSON.parse(await readFile(join(out, "role_cases.json"), "utf8")) as RoleCase[];
  await rmOut(out); await srv.close();
  return { r, cases, findings: (r.json as { detail: Finding[] }).detail };
};

describe("role-escalate", () => {
  const USER = (role: string, i: number): string => JSON.stringify({ id: 1000 + i, name: "Sample User", email: `sample${i}@corp.example`, team: "billing", role, createdAt: "2026-01-01T00:00:00Z", profile: { theme: "dark", locale: "en" } });

  it("role field accepted AND response diverges from baseline → finding; exit 0", async () => {
    let n = 0;
    const { r, findings, cases } = await run({
      "POST /api/users": (h, res) => {
        const b = JSON.parse(h.body || "{}") as Record<string, unknown>;
        n++;
        // Non-echo API: the nonsense field is ignored (response unchanged); the role field is honoured.
        res.writeHead(201, { "content-type": "application/json" }).end(USER(typeof b.role === "string" ? b.role : "member", n));
      },
    }, { "body-template": '{"name":"Sample User","email":"sample@corp.example"}', fields: "role,isAdmin" });
    expect(r.code).toBe(0);
    expect(findings.length).toBeGreaterThan(0);
    expect(findings[0]?.field).toBe("role");
    expect(findings[0]?.evidence).toMatch(/diverged/);
    expect(cases.every((c) => c.accepted)).toBe(true);
    expect(cases.map((c) => c.field)).toContain("isAdmin");
  });

  it("echo-type API (nonsense field also diverges) needs a status change; a mere echo is not a finding → exit 1", async () => {
    const { r, findings } = await run({
      "POST /api/users": (h, res) => {
        const b = JSON.parse(h.body || "{}") as Record<string, unknown>;
        // Echo API: whatever is sent comes back with 200 — no privilege semantics at all.
        res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ ok: true, echo: b, server: "app-1", request: Math.random().toString(36).slice(2) }));
      },
    }, { "body-template": '{"name":"x"}', fields: "role" });
    expect(findings).toEqual([]);
    expect(r.code).toBe(1);
  });

  it("200 whose body is a login page is not an accepted field (judge: login-page)", async () => {
    const { r, findings, cases } = await run({
      "POST /api/users": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Please log in with your corporate account to continue to the user administration area. If you have forgotten your password, use the reset link below.</p></body></html>"),
    }, { "body-template": '{"name":"x"}', fields: "role" });
    expect(cases.every((c) => c.accepted === false)).toBe(true);
    expect(findings).toEqual([]);
    expect(r.code).toBe(1);
  });

  it("200 with a denial body ('not allowed') is not accepted (module wording + judge deniedish)", async () => {
    const { findings, cases } = await run({
      "POST /api/users": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end('{"error":"role change not allowed for this account","code":"E_FORBIDDEN"}'),
    }, { "body-template": '{"name":"x"}', fields: "role" });
    expect(cases.every((c) => c.accepted === false)).toBe(true);
    expect(findings).toEqual([]);
  });

  it("200 SPA shell is not an accepted field (judge: shell-page)", async () => {
    const { findings, cases } = await run({
      "POST /api/users": (_h, res) => res.writeHead(200, { "content-type": "text/html" }).end("<html><body><div id=\"root\"></div><script src=\"/app.js\"></script></body></html>"),
    }, { "body-template": '{"name":"x"}', fields: "role" });
    expect(cases.every((c) => c.accepted === false)).toBe(true);
    expect(findings).toEqual([]);
  });

  it("302 to the login page on POST is not an accepted field (judge: login-redirect)", async () => {
    const { findings, cases } = await run({
      "POST /api/users": (_h, res) => res.writeHead(302, { location: "/login" }).end(),
    }, { "body-template": '{"name":"x"}', fields: "role" });
    expect(cases.every((c) => c.accepted === false)).toBe(true);
    expect(findings).toEqual([]);
  });

  it("usage error → exit 2", async () => {
    const r = await runCommand("role-escalate", ["x"], {});
    expect(r.code).toBe(2);
  });
});
