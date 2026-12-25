import { rawHttpExchange, type RawHttpResult } from "../adapters/rawTunnel.js";
import { writeJson } from "../core/artifacts.js";
import { softBaseline } from "../core/baseline.js";
import { judge, type Response, type Verdict } from "../core/verdict.js";

export interface SmuggleInput {
  readonly baseUrl: string; readonly outputRoot: string; readonly proxy?: string; readonly timeoutMs?: number;
  readonly signal?: AbortSignal; readonly rejectUnauthorized?: boolean;
}
interface Attempt { dimension: string; path: string; status: number; complete: boolean; requestHash: string; responseHash: string; elapsedMs: number; error?: string; receiptId?: string; /** core/verdict's view of the answer (why it is or is not a real backend page). */ verdict?: Verdict }
export interface SmuggleResult {
  readonly baseUrl: string; readonly probed: number; readonly confirmed: false;
  readonly attempts: Attempt[];
  readonly differentials: { dimension: string; variant: string; baselineStatus: number; variantStatus: number; baselineMs: number; variantMs: number; note: string; outcome: "candidate" }[];
  readonly artifacts: { path: string; bytes: number }[];
}
/** Project the raw exchange onto what a judgment needs. */
const asResponse = (r: RawHttpResult, url: string): Response => ({
  status: r.status, body: r.body, bytes: r.receivedBytes || r.body.length, contentType: r.headers["content-type"] ?? "", headers: r.headers, url, finalUrl: url, complete: r.complete, truncated: r.truncated,
});
/** Canonicalization and framing acceptance are candidates, not proof of desync.
 *  Not on strategies/differential by design: every probe is a RAW socket exchange with a
 *  hand-written request line and conflicting framing — the engine's `request()` cannot carry it.
 *  Generic response shapes (login / soft-404 / shell / WAF) still go through core/verdict. */
export const probeSmuggle = async (input: SmuggleInput): Promise<SmuggleResult> => {
  const u = new URL(input.baseUrl); if (!["http:", "https:"].includes(u.protocol)) throw new Error("unsupported URL protocol");
  const prefix = u.pathname.replace(/\/$/, ""); const canonical = `${prefix}/healthz-velric`;
  const variants = [
    ["dot-segment", `${prefix}/x/../healthz-velric`], ["double-slash", `${prefix}//healthz-velric`],
    ["encoded-slash", `${prefix}/%2fhealthz-velric`], ["case", `${prefix}/HEALTHZ-VELRIC`],
    ["semicolon", `${prefix}/;/healthz-velric`], ["dotcase", `${prefix}/./healthz-velric`],
  ] as const;
  const opts = { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 8000, signal: input.signal, rejectUnauthorized: input.rejectUnauthorized, maxBytes: 262144 };
  const attempts: Attempt[] = []; const differentials: SmuggleResult["differentials"] = [];
  const run = async (dimension: string, path: string, soft: Response | undefined, framing = false): Promise<RawHttpResult & { verdict: Verdict }> => {
    const raw = framing
      ? `POST ${path} HTTP/1.1\r\nHost: ${u.host}\r\nConnection: close\r\ncontent-type: application/x-www-form-urlencoded\r\ncontent-length: 5\r\ntransfer-encoding: chunked\r\n\r\n0\r\n\r\n`
      : `GET ${path} HTTP/1.1\r\nHost: ${u.host}\r\nConnection: close\r\n\r\n`;
    const url = u.origin + path;
    const r = await rawHttpExchange(url, Buffer.from(raw, "latin1"), opts);
    const verdict = judge({ soft }, asResponse(r, url), { requestedPath: path });
    attempts.push({ dimension, path, status: r.status, complete: r.complete, requestHash: r.requestHash, responseHash: r.responseHash, elapsedMs: r.elapsedMs, ...(r.error ? { error: r.error } : {}), ...(r.receiptId ? { receiptId: r.receiptId } : {}), ...(r.complete && r.status > 0 ? { verdict } : {}) });
    return { ...r, verdict };
  };
  const baseline = await run("baseline", canonical, undefined);
  // A canonical path that is itself a login wall / shell / denial gives the variants nothing real to differ from.
  if (baseline.complete && baseline.status > 0 && baseline.verdict.kind === "hit") {
    // The front-end's "not found" page: a path variant that merely lands on it is the server NOT routing the
    // variant, not a parser disagreement. Calibrated once, same as every other command's soft-404 reference.
    const soft = await softBaseline(u.origin, { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 8000, headers: { accept: "*/*" } });
    for (const [dimension, path] of variants) {
      if (input.signal?.aborted) break;
      const r = await run(dimension, path, soft);
      // A status/hash difference is a candidate only when the variant is a real backend page: a login page,
      // redirect, SPA fallback, soft-404 or WAF block differs by design and names itself in attempts[].verdict.
      if (r.complete && r.status > 0 && r.verdict.kind === "hit" && (r.status !== baseline.status || r.responseHash !== baseline.responseHash)) differentials.push({ dimension, variant: path, baselineStatus: baseline.status, variantStatus: r.status, baselineMs: baseline.elapsedMs, variantMs: r.elapsedMs, outcome: "candidate", note: "single-hop response difference; parser disagreement and request desynchronization unproven" });
    }
  }
  // CL+TE is only meaningful against a host that answered the canonical request at all.
  if (!input.signal?.aborted && baseline.complete && baseline.status > 0) {
    const r = await run("CL+TE", canonical, undefined, true);
    // "Conflicting framing accepted" needs a real 2xx answer, not a 200 login page / shell / denial body.
    if (r.complete && r.status >= 200 && r.status < 300 && r.verdict.kind === "hit") differentials.push({ dimension: "CL+TE", variant: canonical, baselineStatus: baseline.status, variantStatus: r.status, baselineMs: baseline.elapsedMs, variantMs: r.elapsedMs, outcome: "candidate", note: "conflicting framing accepted; no second-parser disagreement or desync demonstrated" });
  }
  const result: SmuggleResult = { baseUrl: input.baseUrl, probed: attempts.length, confirmed: false, attempts, differentials, artifacts: [] };
  return { ...result, artifacts: [await writeJson(input.outputRoot, "smuggle_probe.json", result)] };
};
