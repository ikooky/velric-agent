import { describe, it, expect, beforeAll, afterAll } from "vitest";
import { mockServer, runCommand, tmpOut, rmOut, type MockServer } from "./helpers.js";

// signed-url: signature/expiry enforcement judged by core/verdict. SignedVerdict enum is frozen:
// unchecked | signature-ignored | expiry-ignored | intact | blocked.
type Case = { name: string; status: number; verdict: string; evidence: string };
const cases = (r: { json: unknown }): Record<string, Case> => Object.fromEntries(((r.json as { cases: Case[] }).cases).map((c) => [c.name, c]));

describe("signed-url", () => {
  let srv: MockServer;
  const XML_ERROR = '<?xml version="1.0" encoding="UTF-8"?>\n<Error><Code>SignatureDoesNotMatch</Code><Message>The request signature we calculated does not match the signature you provided. Check your key and signing method.</Message><RequestId>abc123</RequestId><HostId>host-id-xyz</HostId></Error>';
  const CONTENT = JSON.stringify({ report: "quarterly", rows: Array.from({ length: 40 }, (_, i) => ({ id: i, region: `region-${i}`, amount: i * 137 })), generatedAt: "2026-01-01T00:00:00Z" }, null, 2);
  beforeAll(async () => {
    srv = await mockServer({
      "GET /download/report.json": (h, res) => {
        const q = new URLSearchParams(h.query.replace(/^\?/, ""));
        const hasSig = q.has("X-Amz-Signature");
        const hasExp = q.has("X-Amz-Expires");
        if (!hasSig && !hasExp) return res.writeHead(200, { "content-type": "application/json" }).end(CONTENT); // both stripped → open
        if (!hasSig) return res.writeHead(200, { "content-type": "application/json" }).end(CONTENT); // signature stripped, expiry kept → still served
        if (q.get("X-Amz-Signature") === "0".repeat(64)) return res.writeHead(403, { "content-type": "application/xml" }).end(XML_ERROR); // garbage signature → enforced
        if (!hasExp) return res.writeHead(403, { "content-type": "application/xml" }).end(XML_ERROR); // expiry stripped → enforced (signature covers it)
        if (q.get("X-Amz-Expires") === "604800") return res.writeHead(200, { "content-type": "application/json" }).end(CONTENT); // expiry rewritten → ignored
        return res.writeHead(200, { "content-type": "application/json" }).end(CONTENT); // baseline
      },
    });
  });
  afterAll(() => srv.close());

  it("stripped signature still serves the object → signature-ignored, exploitable, exit 0", async () => {
    const out = await tmpOut("su-");
    const r = await runCommand("signed-url", [`${srv.url}/download/report.json?X-Amz-Signature=abc&X-Amz-Credential=AKIA%2F20260101%2Feu-west-1%2Fs3%2Faws4_request&X-Amz-Expires=3600`, out], {});
    await rmOut(out);
    expect(r.code).toBe(0);
    expect((r.json as { signed: boolean }).signed).toBe(true);
    expect((r.json as { exploitable: boolean }).exploitable).toBe(true);
    const c = cases(r);
    expect(c["baseline"]?.verdict).toBe("intact");
    expect(c["signature-stripped"]?.verdict).toBe("signature-ignored");
    expect(c["signature+expiry-stripped"]?.verdict).toBe("signature-ignored");
    expect(c["expiry-extended"]?.verdict).toBe("expiry-ignored");
  });

  it("403 + storage error XML → blocked (module error signature), with the code in the evidence", async () => {
    const out = await tmpOut("su-");
    const r = await runCommand("signed-url", [`${srv.url}/download/report.json?X-Amz-Signature=abc&X-Amz-Credential=AKIA%2Fx&X-Amz-Expires=3600`, out], {});
    await rmOut(out);
    const c = cases(r);
    expect(c["signature-garbage"]?.verdict).toBe("blocked");
    expect(c["signature-garbage"]?.evidence).toMatch(/SignatureDoesNotMatch/);
    expect(c["expiry-stripped"]?.verdict).toBe("blocked");
  });

  it("2xx that is a login page / SPA shell is NOT an ignored signature", async () => {
    const srv2 = await mockServer({
      // A login-gated frontend answers 200 with its login page for every variant; the backend never saw any of them.
      "*": (h, res) => {
        const q = new URLSearchParams(h.query.replace(/^\?/, ""));
        // Only the exact signed request reaches the backend; every tampered spelling lands on the frontend.
        if (q.get("X-Amz-Signature") === "abc" && q.get("X-Amz-Expires") === "3600") return res.writeHead(200, { "content-type": "application/json" }).end(CONTENT);
        if (!q.has("X-Amz-Signature") && !q.has("X-Amz-Expires")) return res.writeHead(200, { "content-type": "text/html" }).end("<html><body><div id=\"root\"></div><script src=\"/app.js\"></script></body></html>"); // shell
        return res.writeHead(200, { "content-type": "text/html" }).end("<html><body><h1>Sign in</h1><p>Please log in with your corporate account to continue to the download portal. If you have forgotten your password, use the reset link below.</p></body></html>"); // login page
      },
    });
    const out = await tmpOut("su2-");
    const r = await runCommand("signed-url", [`${srv2.url}/download/report.json?X-Amz-Signature=abc&X-Amz-Expires=3600`, out], {});
    await rmOut(out); await srv2.close();
    const c = cases(r);
    expect(c["signature-stripped"]?.verdict).toBe("blocked");
    expect(c["expiry-stripped"]?.verdict).toBe("blocked");
    expect(c["signature+expiry-stripped"]?.verdict).toBe("blocked");
    expect(c["expiry-extended"]?.verdict).toBe("blocked");
    expect(c["signature+expiry-stripped"]?.evidence).toMatch(/soft-404/); // shell matched the calibrated fallback
    expect((r.json as { exploitable: boolean }).exploitable).toBe(false);
    expect(r.code).toBe(1);
  });

  it("fully enforced backend → every variant blocked, exit 1", async () => {
    const srv3 = await mockServer({ "*": (_h, res) => res.writeHead(403, { "content-type": "application/xml" }).end(XML_ERROR) });
    const out = await tmpOut("su3-");
    const r = await runCommand("signed-url", [`${srv3.url}/download/report.json?X-Amz-Signature=abc&X-Amz-Expires=3600`, out], {});
    await rmOut(out); await srv3.close();
    const c = cases(r);
    expect(Object.values(c).filter((x) => x.name !== "baseline").every((x) => x.verdict === "blocked")).toBe(true);
    expect(r.code).toBe(1);
  });

  it("usage error → exit 2", async () => {
    const r = await runCommand("signed-url", ["x"], {});
    expect(r.code).toBe(2);
  });
});
