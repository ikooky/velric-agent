import { differential, type Variant } from "../strategies/differential.js";
import { writeJson } from "../core/artifacts.js";

/** HTTP verb/ACL matrix: cross GET/POST/PUT/DELETE/PATCH/OPTIONS against
 *  protected endpoints to find verb-level ACL gaps (GET blocked but PUT
 *  open, method-override tunnels, 405 vs 403 semantic drift). This file
 *  declares the verbs; the baseline (the denied GET + the origin's soft-404
 *  shape), the variant loop, admissibility (core/verdict) and case records
 *  come from strategies/differential. */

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
  const urls = input.urls.slice(0, input.maxUrls ?? 15);
  const matrix: VerbMatrixResult["matrix"] = [];
  const verbGaps: VerbMatrixResult["verbGaps"] = [];

  const verbs = input.allowDestructive ? VERBS : VERBS.filter((v) => !MUTATING_VERBS.has(v));
  // GET is the baseline request; every other verb is a variant of it.
  const variants: Variant[] = verbs.filter((v) => v !== "GET").map((verb) => ({
    name: verb,
    mutate: (spec) => ({ ...spec, method: verb, body: MUTATING_VERBS.has(verb) ? "{}" : undefined }),
    describe: (spec) => `${verb} ${spec.url}`,
  }));

  for (const url of urls) {
    const r = await differential(
      { url, method: "GET", headers: input.headers, identity: { kind: "cookie", value: input.cookie } },
      variants,
      {
        outputRoot: input.outputRoot,
        artifactName: "verb_matrix.json",
        proxy: input.proxy,
        timeoutMs: input.timeoutMs ?? 8000,
        // The denied GET is the unchanged reference; the origin's soft-404 page explains a 2xx that is not a gap.
        baseline: { unchanged: true, soft: true },
      },
    );
    const getBaseline = r.baseline;
    matrix.push({ url, verb: "GET", status: getBaseline?.status ?? 0, bytes: getBaseline?.bytes ?? 0 });
    if (!getBaseline || !GATED.has(getBaseline.status)) continue; // nothing was denied: no gap to find
    for (const c of r.cases) {
      matrix.push({ url, verb: c.variant, status: c.status, bytes: c.bytes });
      // OPTIONS 200 is a CORS-preflight property, not an ACL gap — excluded (module rule).
      if (c.variant === "OPTIONS") continue;
      // A gap needs CONTENT the GET was denied: judge hit (login pages, soft-404 fallbacks,
      // denied-ish 200s, SPA shells and WAF pages are misses).
      if (c.verdict.kind !== "hit") continue;
      verbGaps.push({ url, verb: c.variant, getBaseline: getBaseline.status, verbStatus: c.status, note: `${getBaseline.status} on GET but ${c.status} on ${c.variant} — verb-level ACL gap${c.verdict.confidence === "confirmed" ? "" : ` (${c.verdict.evidence})`}` });
    }
  }

  const artifact = await writeJson(input.outputRoot, "verb_matrix.json", { probed: urls.length, matrix, verbGaps });
  return { probed: urls.length, matrix, verbGaps, artifacts: [artifact] };
};
