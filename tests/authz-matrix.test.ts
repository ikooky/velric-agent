import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, respond, type MockServer } from "./helpers.js";
import { authzMatrix } from "../src/strategies/authzMatrix.js";

// strategies/authzMatrix: one judgment per cell; deniedish-200 and shells are ambiguous, not allowed;
// a role allowed nowhere has no credible denials.
describe("authzMatrix", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /admin/users": (h, res) => /role=admin/.test(h.headers.cookie ?? "") ? respond(200, JSON.stringify(Array.from({ length: 12 }, (_, i) => ({ id: i + 1, name: `user${i}`, email: `u${i}@example.test`, role: i === 0 ? "root" : "member", createdAt: "2026-01-0" + ((i % 9) + 1) }))))(h, res) : /role=user/.test(h.headers.cookie ?? "") ? respond(200, '{"error":"access denied"}')(h, res) : res.writeHead(302, { location: "/login" }).end(""),
      "GET /public": respond(200, "<html><body><h1>Welcome</h1><p>Public page with real content about the product.</p>" + "<p>Pricing, documentation, support and contact information are available to every visitor without an account. Read the getting-started guide, browse the API reference, or open an account for member-only data.</p>".repeat(3) + "</body></html>"),
      "GET /dead": (h, res) => /role=admin/.test(h.headers.cookie ?? "") ? respond(200, '{"ok":true,"scope":"dead","rows":12,"note":"administrative overview of the dead endpoint with enough payload to not look like a shell"}')(h, res) : respond(403, "forbidden")(h, res),
    });
  });
  afterAll(() => srv.close());

  it("lands allowed / denied / ambiguous per cell and aggregates per endpoint", async () => {
    const roles = { admin: "role=admin", user: "role=user", anon: "x=1" } as const;
    const specs = ["/admin/users", "/public", "/dead"].flatMap((p) => Object.entries(roles).map(([role, c]) => ({ url: `${srv.url}${p}`, role, identity: { kind: "header" as const, value: `Cookie: ${c}` } })));
    const r = await authzMatrix(specs);
    const cell = (p: string, role: string) => r.cells.find((c) => c.endpoint === `${srv.url}${p}` && c.role === role)!;
    expect(cell("/admin/users", "admin").access).toBe("allowed");
    expect(cell("/admin/users", "user").access).toBe("ambiguous");   // 200 + denial JSON
    expect(cell("/admin/users", "anon").access).toBe("denied");      // 302 → /login
    expect(cell("/dead", "user").access).toBe("denied");             // 403
    expect(cell("/public", "anon").access).toBe("allowed");
    const admin = r.accessByUrl.find((a) => a.endpoint === `${srv.url}/admin/users`)!;
    expect(admin.allowedRoles).toEqual(["admin"]);
    expect(admin.deniedRoles).toEqual(["anon"]);
    expect(admin.ambiguousRoles).toEqual(["user"]);
    expect(r.credentialWorks("admin")).toBe(true);
    expect(r.credentialWorks("user")).toBe(true); // allowed on /public
  });

  it("a role allowed nowhere is not a credible denial", async () => {
    const r = await authzMatrix([{ url: `${srv.url}/dead`, role: "ghost", identity: { kind: "header" as const, value: "Cookie: role=ghost" } }]);
    expect(r.cells[0]!.access).toBe("denied");
    expect(r.credentialWorks("ghost")).toBe(false);
  });
});
