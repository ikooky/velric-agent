import { writeJson } from "../core/artifacts.js";
import { softBaseline } from "../core/baseline.js";
import { request } from "../core/http.js";
import { judge } from "../core/verdict.js";

/** HTTP verb/ACL matrix: cross GET/POST/PUT/DELETE/PATCH/OPTIONS against
 *  protected endpoints to find verb-level ACL gaps (GET blocked but PUT
 *  open, method-override tunnels, 405 vs 403 semantic drift). */

export interface VerbMatrixInput {
  readonly urls: string[];
  readonly outputRoot: string;
  readonly cookie?: string;
  readonly headers?: Record<string, string>;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly maxUrls?: number;
  /** Fire DELETE/PUT/PATCH (mutating, potentially destructive). Default OFF:
   *  a verb probe that lands could modify or destroy real records. */
  readonly allowDestructive?: boolean;
}

export interface VerbMatrixResult {
  readonly probed: number;
  readonly matrix: { url: string; verb: string; status: number; bytes: number }[];
  /** endpoint × verb cells where an unauthenticated/low-priv caller gets 2xx on a mutating verb while GET is denied */
  readonly verbGaps: { url: string; verb: string; getBaseline: number; verbStatus: number; note: string }[];
  readonly artifacts: { path: string; bytes: number }[];
}

const VERBS = ["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS"] as const;
/** A mutating verb carrying a syntactically valid but empty body; never sent
 *  unless allowDestructive is set. */
const MUTATING_VERBS = new Set(["POST", "PUT", "DELETE", "PATCH"]);
const GATED = new Set([401, 403]);

export const probeVerbMatrix = async (input: VerbMatrixInput): Promise<VerbMatrixResult> => {
  const opts = { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 8000, headers: input.headers, identity: { kind: "cookie", value: input.cookie } as const };

  const urls = input.urls.slice(0, input.maxUrls ?? 15);
  const matrix: VerbMatrixResult["matrix"] = [];
  const verbGaps: VerbMatrixResult["verbGaps"] = [];

  const verbs = input.allowDestructive ? VERBS : VERBS.filter((v) => !MUTATING_VERBS.has(v));
  for (const url of urls) {
    let getBaseline: { status: number; response: Awaited<ReturnType<typeof request>> } | undefined;
    let soft: Awaited<ReturnType<typeof softBaseline>>;
    for (const verb of verbs) {
      const r = await request(url, { ...opts, method: verb, body: MUTATING_VERBS.has(verb) ? "{}" : undefined });
      matrix.push({ url, verb, status: r.status, bytes: r.bytes });
      if (verb === "GET") {
        if (GATED.has(r.status)) {
          getBaseline = { status: r.status, response: r };
          // Soft-404 shape of this origin: a 2xx that is really the router's "not found" page is not a gap.
          soft = await softBaseline(url, { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 8000, headers: input.headers, identity: opts.identity });
        }
        continue;
      }
      if (!getBaseline) continue;
      // OPTIONS 200 is a CORS-preflight property, not an ACL gap — excluded.
      if (verb === "OPTIONS") continue;
      // A gap needs CONTENT the GET was denied: login pages, soft-404 fallbacks, denied-ish
      // 200s, SPA shells and WAF pages are decided in core/verdict, not here.
      const j = judge({ denied: getBaseline.response, soft, unchanged: getBaseline.response }, { ...r, url }, { requestedPath: new URL(url).pathname });
      if (j.kind === "hit") {
        verbGaps.push({ url, verb, getBaseline: getBaseline.status, verbStatus: r.status, note: `${getBaseline.status} on GET but ${r.status} on ${verb} — verb-level ACL gap${j.confidence === "confirmed" ? "" : ` (${j.evidence})`}` });
      }
    }
  }

  const artifact = await writeJson(input.outputRoot, "verb_matrix.json", { probed: urls.length, matrix, verbGaps });
  return { probed: urls.length, matrix, verbGaps, artifacts: [artifact] };
};
