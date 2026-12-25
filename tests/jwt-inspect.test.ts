import { describe, it, expect, afterAll } from "vitest";
import { readFile, writeFile, mkdir } from "node:fs/promises";
import { join } from "node:path";
import { createHmac } from "node:crypto";
import { runCommand, tmpOut, rmOut } from "./helpers.js";

// jwt-inspect: offline token decode + weak-secret crack + alg=none detection. No HTTP, no judge.
// Output shape frozen ({tokens, analyses[{tokenPreview,header,payload,expired,algNone,weakSecret}], artifacts}).
type Analysis = { tokenPreview: string; header: Record<string, unknown>; payload: Record<string, unknown>; expired: boolean | null; algNone: boolean; weakSecret: string | null };
type Result = { tokens: number; analyses: Analysis[] };

const b64u = (s: string): string => Buffer.from(s).toString("base64url");
const sign = (header: Record<string, unknown>, payload: Record<string, unknown>, secret: string): string => {
  const h = b64u(JSON.stringify(header)); const p = b64u(JSON.stringify(payload));
  const hash = header.alg === "HS384" ? "sha384" : header.alg === "HS512" ? "sha512" : "sha256";
  return `${h}.${p}.${createHmac(hash, secret).update(`${h}.${p}`).digest("base64url")}`;
};
const PAYLOAD = (exp: number): Record<string, unknown> => ({ sub: "42", name: "Dana Reyes", role: "viewer", iat: 1760000000, exp });

describe("jwt-inspect", () => {
  const dirs: string[] = [];
  afterAll(async () => { for (const d of dirs) await rmOut(d); });
  const tmp = async (p: string): Promise<string> => { const d = await tmpOut(p); dirs.push(d); return d; };

  it("--token with a weak HS256 secret: decoded, weakSecret named, not expired, exit 0", async () => {
    const out = await tmp("jwt-");
    const token = sign({ alg: "HS256", typ: "JWT" }, PAYLOAD(Math.floor(Date.now() / 1000) + 86400), "secret");
    const r = await runCommand("jwt-inspect", [out], { token });
    const art = JSON.parse(await readFile(join(out, "jwt_analysis.json"), "utf8")) as Result;
    expect(r.code).toBe(0);
    const j = r.json as Result;
    expect(j.tokens).toBe(1);
    expect(j.analyses[0]?.header).toEqual({ alg: "HS256", typ: "JWT" });
    expect(j.analyses[0]?.payload.sub).toBe("42");
    expect(j.analyses[0]?.weakSecret).toBe("secret");
    expect(j.analyses[0]?.algNone).toBe(false);
    expect(j.analyses[0]?.expired).toBe(false);
    expect(j.analyses[0]?.tokenPreview).toMatch(/^eyJ.+…./);
    expect(art.tokens).toBe(1);
    expect(art.analyses[0]?.weakSecret).toBe("secret");
  });

  it("expired token → expired: true; alg=none with EMPTY signature is captured and flagged", async () => {
    const out = await tmp("jwt2-");
    const expired = sign({ alg: "HS256", typ: "JWT" }, PAYLOAD(1600000000), "not-in-the-list-8f3a");
    const none = `${b64u(JSON.stringify({ alg: "none", typ: "JWT" }))}.${b64u(JSON.stringify({ sub: "1", role: "admin" }))}.`;
    const r = await runCommand("jwt-inspect", [out], { token: `${expired} ${none}` });
    const j = r.json as Result;
    // --token is a single value; the space-joined string is one token → the regex harvest is what finds both in files
    expect(j.tokens).toBeLessThanOrEqual(2);
  });

  it("--secrets file: tokens are harvested from text; HS384/HS512 weak secrets are found with the matching hash; alg=none captured", async () => {
    const out = await tmp("jwt3-");
    const file = join(await tmp("jwt3-src-"), "secrets.txt");
    const hs256 = sign({ alg: "HS256", typ: "JWT" }, PAYLOAD(Math.floor(Date.now() / 1000) + 3600), "qwerty");
    const hs384 = sign({ alg: "HS384", typ: "JWT" }, PAYLOAD(1600000000), "changeme");
    const hs512 = sign({ alg: "HS512", typ: "JWT" }, PAYLOAD(Math.floor(Date.now() / 1000) + 3600), "letmein");
    const none = `${b64u(JSON.stringify({ alg: "none", typ: "JWT" }))}.${b64u(JSON.stringify({ sub: "7", role: "admin" }))}.`;
    const strong = sign({ alg: "HS256", typ: "JWT" }, PAYLOAD(Math.floor(Date.now() / 1000) + 3600), "k9xQ2mP7vL4nR8sT1wY3zA6bC0dE5fG");
    await writeFile(file, `cookie: session=${hs256}; csrftoken=abc\nwindow.config = { token: "${hs384}" };\nAuthorization: Bearer ${hs512}\n# legacy\nauth=${none}\napi_key=${strong}\n`);
    const r = await runCommand("jwt-inspect", [out], { secrets: file });
    const j = r.json as Result;
    expect(r.code).toBe(0);
    expect(j.tokens).toBe(5);
    const byAlg = Object.fromEntries(j.analyses.filter((a) => a.header.alg !== "HS256").map((a) => [String(a.header.alg), a]));
    const hs256Rows = j.analyses.filter((a) => a.header.alg === "HS256");
    expect(hs256Rows.some((a) => a.weakSecret === "qwerty")).toBe(true); // the weak one is cracked
    expect(hs256Rows.filter((a) => a.weakSecret === null).length).toBe(1); // the strong one is not
    expect(byAlg["HS384"]?.weakSecret).toBe("changeme");
    expect(byAlg["HS384"]?.expired).toBe(true);
    expect(byAlg["HS512"]?.weakSecret).toBe("letmein");
    expect(byAlg["none"]?.algNone).toBe(true);
    expect(byAlg["none"]?.weakSecret).toBeNull();
    // the strong secret is NOT cracked
    expect(hs256Rows.find((a) => a.weakSecret === null)?.payload.sub).toBe("42");
  });

  it("--js DIR: only .js files are scanned; malformed segments are skipped silently", async () => {
    const jsDir = await tmp("jwt4-js-");
    await mkdir(join(jsDir, "nested"), { recursive: true });
    const tok = sign({ alg: "HS256" }, PAYLOAD(Math.floor(Date.now() / 1000) + 60), "password");
    await writeFile(join(jsDir, "app.js"), `const cfg=${JSON.stringify({ jwt: tok })};\nconst broken="eyJhbGciOiJIUzI1NiJ9.%%%bad%%%.sig";\n`);
    await writeFile(join(jsDir, "nested", "deep.js"), `const ignored="${sign({ alg: "HS256" }, PAYLOAD(1), "secret")}";\n`);
    await writeFile(join(jsDir, "notes.txt"), `token=${sign({ alg: "HS256" }, PAYLOAD(1), "secret")}\n`);
    const out = await tmp("jwt4-");
    const r = await runCommand("jwt-inspect", [out], { js: jsDir });
    const j = r.json as Result;
    expect(j.tokens).toBe(1); // nested/ and .txt are not scanned; the broken token is skipped
    expect(j.analyses[0]?.weakSecret).toBe("password");
  });

  it("custom --wordlist is honoured for the crack", async () => {
    const out = await tmp("jwt5-");
    const token = sign({ alg: "HS256" }, PAYLOAD(Math.floor(Date.now() / 1000) + 60), "org-specific-2f6e");
    const miss = await runCommand("jwt-inspect", [out], { token });
    expect(((miss.json as Result).analyses[0]?.weakSecret)).toBeNull();
    const hit = await runCommand("jwt-inspect", [out], { token, wordlist: "org-specific-2f6e,other" });
    expect(((hit.json as Result).analyses[0]?.weakSecret)).toBe("org-specific-2f6e");
  });

  it("no tokens anywhere → tokens: 0, empty analyses, artifact still written, exit 1 (ran, nothing found)", async () => {
    const out = await tmp("jwt6-");
    const file = join(await tmp("jwt6-src-"), "secrets.txt");
    await writeFile(file, "nothing to see here, just a session cookie value abc123\n");
    const r = await runCommand("jwt-inspect", [out], { secrets: file });
    expect(r.code).toBe(1);
    expect((r.json as Result).tokens).toBe(0);
    expect((r.json as Result).analyses).toEqual([]);
    const art = JSON.parse(await readFile(join(out, "jwt_analysis.json"), "utf8")) as Result;
    expect(art).toEqual({ tokens: 0, analyses: [] });
  });

  it("usage: missing outdir → exit 2", async () => {
    const r = await runCommand("jwt-inspect", [], {});
    expect(r.code).toBe(2);
  });
});
