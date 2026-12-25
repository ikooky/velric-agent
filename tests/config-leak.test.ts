import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { readFile } from "node:fs/promises";
import { join } from "node:path";
import { mockServer, runCommand, tmpOut, rmOut, respond, type MockServer } from "./helpers.js";

// runtime-config-leak: 2xx reachability/soft-404/login/denial decided by core/verdict; secret regexes stay module-local.
const SHELL = "<html><head><title>App</title><link rel=\"stylesheet\" href=\"/assets/app.css\"></head><body><div id=\"root\"></div><noscript>You need to enable JavaScript to run this app.</noscript><script src=\"/assets/app.js\" defer></script></body></html>";

describe("runtime-config-leak", () => {
  let srv: MockServer;
  beforeAll(async () => {
    srv = await mockServer({
      "GET /config.js": respond(200, "window.__CONFIG__ = {\n  apiBaseUrl: \"https://api.staging.example.internal/v2\",\n  firebase: { apiKey: \"AIzaSyA1b2C3d4E5f6G7h8J9k0LmNoPqRsTuVwX\", authDomain: \"app.firebaseapp.com\", projectId: \"app-prod\" },\n  stripe: { publishable: \"pk_live_51H8exampleexample\" },\n  sentry: \"https://1a2b3c4d5e6f708192a3b4c5d6e7f801@o450000.ingest.sentry.io/4500001\",\n  internalHost: \"http://192.168.10.20:8080/admin\",\n};\n", { "content-type": "application/javascript" }),
      "GET /env.js": respond(200, "export const ENV = { SUPABASE_URL: 'https://xyz.supabase.co', ANON_KEY: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJyb2xlIjoiYW5vbiJ9.aVeryLongSignatureValueHere1234567890', MAPBOX: 'pk.eyJ1IjoiYXBwIiwiYSI6IjEyMzQ1Njc4OTAxMjM0NSJ9.abcDEFghiJKLmnoPQRstuV' };\n", { "content-type": "application/javascript" }),
      "GET /config.json": respond(200, '{"error":"access denied","message":"Forbidden: you are not permitted to read this configuration"}'),        // deniedish 200 → not a config file
      "GET /runtime-config.json": respond(200, "<html><body><h1>Sign in</h1><p>Please log in to continue. Enter your credentials to access the configuration service and manage environment settings for your applications.</p><form><input type=password></form></body></html>"), // login wall 200 → not a config file
      "GET /app-config.js": (_h, res) => res.writeHead(302, { location: "/login" }).end(""),                                                           // redirect → not a file entry
      "*": respond(200, SHELL),                                                                                                                      // SPA fallback for every other path incl. the soft probe
    });
  });
  afterAll(() => srv.close());

  it("real config bundles are reported with masked secrets; deniedish 200, login wall, redirect and SPA fallback are not", async () => {
    const out = await tmpOut("cl-");
    const r = await runCommand("runtime-config-leak", [srv.url, out], {});
    const artifact = JSON.parse(await readFile(join(out, "config_leak.json"), "utf8")) as { files: { path: string }[]; secrets: { path: string; kind: string }[] };
    await rmOut(out);
    expect(r.code).toBe(0);
    const j = r.json as { files: { path: string; looksLikeConfig: boolean; secretKinds: string[]; evidence: string }[]; secrets: { path: string; kind: string; masked: string }[] };
    expect(j.files.map((f) => f.path).sort()).toEqual(["/config.js", "/env.js"]);
    expect(j.files.every((f) => f.looksLikeConfig)).toBe(true);
    expect(j.files.find((f) => f.path === "/config.js")!.secretKinds).toEqual(expect.arrayContaining(["google-api-key", "firebase-config", "stripe-pk", "sentry-dsn", "internal-host", "staging-url"]));
    expect(j.files.find((f) => f.path === "/env.js")!.secretKinds).toEqual(expect.arrayContaining(["supabase-key", "mapbox-token"]));
    const stripe = j.secrets.find((s) => s.kind === "stripe-pk")!;
    expect(stripe.masked).toMatch(/\*\*\*/);
    expect(stripe.masked).not.toContain("pk_live_51H8exampleexample");
    // artifact lists the same files; SPA fallbacks (status 200, not config) are omitted as before
    expect(artifact.files.map((f) => f.path).sort()).toEqual(["/config.js", "/env.js"]);
    expect(artifact.secrets.length).toBe(j.secrets.length);
  });

  it("nothing exposed (SPA fallback everywhere) → exit 1, no files, no secrets", async () => {
    const s2 = await mockServer({ "*": respond(200, SHELL) });
    const out2 = await tmpOut("cl3-");
    const r2 = await runCommand("runtime-config-leak", [s2.url, out2], {});
    await rmOut(out2); await s2.close();
    expect(r2.code).toBe(1);
    const j2 = r2.json as { files: unknown[]; secrets: unknown[] };
    expect(j2.files).toEqual([]);
    expect(j2.secrets).toEqual([]);
  });

  it("usage → exit 2", async () => {
    expect((await runCommand("runtime-config-leak", [srv.url], {})).code).toBe(2);
  });
});
