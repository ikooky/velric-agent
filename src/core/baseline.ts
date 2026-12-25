import { request, type FetchResult, type RequestOptions, type Identity } from "./http.js";
import { normalizeBody, charSimilarity } from "./text.js";

/** Anything that can fetch a URL — the real request() or a test double. */
export type FetchLike = (url: string, o?: RequestOptions) => Promise<FetchResult>;

export interface BaselineOptions {
  readonly fetch?: FetchLike;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly headers?: Readonly<Record<string, string>>;
  readonly identity?: Identity;
  /** Random soft-404 probes (default 2). */
  readonly probes?: number;
  /** Responses whose pairwise similarity must reach this to count as one stable shape. */
  readonly stableThreshold?: number;
}

const randomSegment = (): string => `velric-${Math.random().toString(36).slice(2, 10)}-${Date.now().toString(36)}`;

/** Probe the same origin with random nonexistent paths. Returns the first response
 *  when all probes agree (same status, pairwise similarity ≥ threshold) — i.e. the
 *  server has a stable "not found" shape. undefined when it does not (no calibration). */
export const softBaseline = async (baseUrl: string, o: BaselineOptions = {}): Promise<FetchResult | undefined> => {
  const fetch = o.fetch ?? request;
  const origin = new URL(baseUrl).origin;
  const probes = o.probes ?? 2;
  const resps: FetchResult[] = [];
  for (let i = 0; i < probes; i++) {
    const r = await fetch(`${origin}/${randomSegment()}`, { proxy: o.proxy, timeoutMs: o.timeoutMs ?? 8000, headers: o.headers, identity: o.identity });
    if (r.status === 0) continue;
    resps.push(r);
  }
  if (resps.length < 2) return resps[0];
  const t = o.stableThreshold ?? 0.95;
  for (let i = 1; i < resps.length; i++) {
    if (resps[i]!.status !== resps[0]!.status) return undefined;
    if (charSimilarity(normalizeBody(resps[0]!.body), normalizeBody(resps[i]!.body)) < t) return undefined;
  }
  return resps[0];
};

/** Fetch a known gated URL as-is (no credentials): the "denied" reference. */
export const unchangedBaseline = async (url: string, o: BaselineOptions = {}): Promise<FetchResult> =>
  (o.fetch ?? request)(url, { proxy: o.proxy, timeoutMs: o.timeoutMs ?? 10000, headers: o.headers, identity: o.identity });

export interface DualBaseline {
  readonly known: FetchResult;
  readonly random: FetchResult;
  /** Which channel distinguishes the two: status, body, or none. */
  readonly oracle: "status" | "body" | "none";
  readonly bodyDistance: number;
}

/** Two references for enumeration oracles: a known-valid subject and a random one.
 *  The oracle is "status" when the two differ by status, else "body" when their
 *  bodies differ by more than `minDistance`, else "none" (blind). */
export const dualBaseline = async (
  fetchKnown: () => Promise<FetchResult>,
  fetchRandom: () => Promise<FetchResult>,
  opts: { readonly minDistance?: number } = {},
): Promise<DualBaseline> => {
  const [known, random] = await Promise.all([fetchKnown(), fetchRandom()]);
  const bodyDistance = charSimilarity(normalizeBody(known.body), normalizeBody(random.body));
  const oracle = known.status !== random.status ? "status" : bodyDistance < (opts.minDistance ?? 0.98) ? "body" : "none";
  return { known, random, oracle, bodyDistance };
};
