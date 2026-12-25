import { describe, it, expect } from "vitest";
import { createHmac, randomBytes } from "node:crypto";
import { mockServer, runCommand, tmpOut, rmOut } from "./helpers.js";

// jwt-attack: the authentication oracle (repeatable proof vs invalid/anonymous controls) is the
// module's; whether a response is an authenticated resource, a denial, a login wall or a WAF page
// is core/verdict's. Attack verdict enum (vulnerable|safe|inconclusive) is frozen.
type Attack = { name: string; verdict: string; baseline: number; tampered: number; scope?: string };
const attacks = (r: { json: unknown }): Record<string, Attack> => Object.fromEntries(((r.json as { attacks: Attack[] }).attacks).map((a) => [a.name, a]));
const b64 = (s: string | Buffer): string => Buffer.from(s).toString("base64url");
const hs256 = (header: Record<string, unknown>, payload: Record<string, unknown>, secret: string): string => {
  const h = b64(JSON.stringify(header)); const p = b64(JSON.stringify(payload));
  return `${h}.${p}.${b64(createHmac("sha256", secret).update(`${h}.${p}`).digest())}`;
};
const PAYLOAD = { sub: "u1", email: "u1@corp.example", roles: ["member"], iat: 1700000000 };
const RESOURCE = JSON.stringify({ sub: "u1", email: "u1@corp.example", roles: ["member"], profile: { name: "Ana", team: "billing" }, quota: 42 });
const UNAUTH = '{"error":"unauthenticated"}';
const INVALID = '{"error":"invalid token"}';

describe("jwt-attack", () => {
  const weak = hs256({ alg: "HS256", typ: "JWT" }, PAYLOAD, "changeme");
  const strong = hs256({ alg: "HS256", typ: "JWT" }, PAYLOAD, randomBytes(32).toString("hex"));

  it("alg:none accepted with the same proof → vulnerable; weak secret cracked offline; exit 0", async () => {
    const srv = await mockServer({
      "GET /api/me": (h, res) => {
        const auth = h.headers.authorization ?? "";
        const [hdr, p, sig] = auth.replace(/^Bearer /, "").split(".") as [string, string, string];
        if (!hdr) return res.writeHead(401, { "content-type": "application/json" }).end(UNAUTH);
        const header = JSON.parse(Buffer.from(hdr, "base64url").toString()) as { alg: string };
        if (header.alg === "none" && sig === "") return res.writeHead(200, { "content-type": "application/json" }).end(RESOURCE); // the bug
        if (sig === b64(createHmac("sha256", "changeme").update(`${hdr}.${p}`).digest())) return res.writeHead(200, { "content-type": "application/json" }).end(RESOURCE);
        return res.writeHead(401, { "content-type": "application/json" }).end(INVALID);
      },
    });
    const out = await tmpOut("jwt-");
    const r = await runCommand("jwt-attack", [weak, `${srv.url}/api/me`, out], {});
    await rmOut(out); await srv.close();
    expect(r.code).toBe(0);
    expect((r.json as { oracle: { valid: boolean } }).oracle.valid).toBe(true);
    const a = attacks(r);
    expect(a["alg_none"]?.verdict).toBe("vulnerable");
    expect(a["kid_traversal_devnull"]?.verdict).toBe("safe");
    expect(a["weak_secret"]?.verdict).toBe("vulnerable");
    expect(a["weak_secret"]?.scope).toBe("offline-signature");
  });

  it("fully verifying endpoint, uncrackable secret → every attack safe, exit 1", async () => {
    const srv = await mockServer({
      "GET /api/me": (h, res) => {
        const auth = h.headers.authorization ?? "";
        if (!auth) return res.writeHead(401, { "content-type": "application/json" }).end(UNAUTH);
        if (auth === `Bearer ${strong}`) return res.writeHead(200, { "content-type": "application/json" }).end(RESOURCE);
        return res.writeHead(401, { "content-type": "application/json" }).end(INVALID);
      },
    });
    const out = await tmpOut("jwt2-");
    const r = await runCommand("jwt-attack", [strong, `${srv.url}/api/me`, out], {});
    await rmOut(out); await srv.close();
    expect(r.code).toBe(1);
    const a = attacks(r);
    expect(a["alg_none"]?.verdict).toBe("safe");
    expect(a["kid_traversal_devnull"]?.verdict).toBe("safe");
    expect(a["weak_secret"]?.verdict).toBe("safe");
  });

  it("forged token answered by a WAF block page is inconclusive, never 'safe'", async () => {
    const srv = await mockServer({
      "GET /api/me": (h, res) => {
        const auth = h.headers.authorization ?? "";
        if (!auth) return res.writeHead(401, { "content-type": "application/json" }).end(UNAUTH);
        if (auth === `Bearer ${strong}`) return res.writeHead(200, { "content-type": "application/json" }).end(RESOURCE);
        const header = JSON.parse(Buffer.from(auth.replace(/^Bearer /, "").split(".")[0]!, "base64url").toString()) as { alg: string };
        if (header.alg === "none") return res.writeHead(403, { server: "cloudflare", "content-type": "text/html" }).end("<html><head><title>Attention Required! | Cloudflare</title></head><body><h1>Attention Required! | Cloudflare</h1><p>The request was blocked by a security rule. cf-ray: 7f3a</p></body></html>");
        return res.writeHead(401, { "content-type": "application/json" }).end(INVALID);
      },
    });
    const out = await tmpOut("jwt3-");
    const r = await runCommand("jwt-attack", [strong, `${srv.url}/api/me`, out], {});
    await rmOut(out); await srv.close();
    expect(attacks(r)["alg_none"]?.verdict).toBe("inconclusive");
    expect(r.code).toBe(1);
  });

  it("forged token answered by a 200 login page is not vulnerable (judge: login-page)", async () => {
    const srv = await mockServer({
      "GET /api/me": (h, res) => {
        const auth = h.headers.authorization ?? "";
        if (!auth) return res.writeHead(401, { "content-type": "application/json" }).end(UNAUTH);
        if (auth === `Bearer ${strong}`) return res.writeHead(200, { "content-type": "application/json" }).end(RESOURCE);
        const header = JSON.parse(Buffer.from(auth.replace(/^Bearer /, "").split(".")[0]!, "base64url").toString()) as { alg: string };
        if (header.alg === "none") return res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Please log in with your corporate account to continue. If you have forgotten your password, use the reset link below.</p></body></html>");
        return res.writeHead(401, { "content-type": "application/json" }).end(INVALID);
      },
    });
    const out = await tmpOut("jwt4-");
    const r = await runCommand("jwt-attack", [strong, `${srv.url}/api/me`, out], {});
    await rmOut(out); await srv.close();
    expect(attacks(r)["alg_none"]?.verdict).toBe("safe"); // the wall refused the forgery
    expect(r.code).toBe(1);
  });

  it("a public endpoint (anonymous gets the same resource) cannot authenticate a forgery → oracle invalid, attacks inconclusive", async () => {
    const srv = await mockServer({ "GET /api/me": (_h, res) => res.writeHead(200, { "content-type": "application/json" }).end(RESOURCE) });
    const out = await tmpOut("jwt5-");
    const r = await runCommand("jwt-attack", [strong, `${srv.url}/api/me`, out], {});
    await rmOut(out); await srv.close();
    expect((r.json as { oracle: { valid: boolean } }).oracle.valid).toBe(false);
    expect(attacks(r)["alg_none"]?.verdict).toBe("inconclusive");
    expect(r.code).toBe(1);
  });

  it("usage error → exit 2", async () => {
    const r = await runCommand("jwt-attack", ["x"], {});
    expect(r.code).toBe(2);
  });
});
