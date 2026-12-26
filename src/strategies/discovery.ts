/**
 * strategies/discovery — content discovery loop shared by path / directory / panel / backup probes.
 *
 * Shape: build a list of candidate URLs → fetch each (bounded concurrency, one attempt, manual
 * redirects) → judge every admissible response against a soft-404 reference → keep the hits.
 * The caller owns what differs: the candidate list (wordlist / fingerprint table / suffix
 * mutation), any second-pass confirmation (panel fingerprint), clustering, and the output shape.
 *
 * Baseline: "random-probe" calibrates per distinct origin (core/baseline softBaseline: three random
 * probes must agree by status and pairwise body similarity), or pass a FetchResult you already have
 * so several targets share one calibration.
 */
import { request, type FetchResult, type RequestOptions } from "../core/http.js";
import { softBaseline } from "../core/baseline.js";
import { judge, type JudgeOptions, type Verdict } from "../core/verdict.js";

export interface DiscoveryTarget {
  readonly url: string;
  /** Carried onto the hit so the caller can map it back (word, panel kind, suffix…). */
  readonly tag?: string;
  readonly headers?: Readonly<Record<string, string>>;
}

export interface DiscoveryOptions {
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  readonly identity?: RequestOptions["identity"];
  readonly concurrency?: number;
  /** Sleep between requests when concurrency is 1 (serial mode honours a caller's --delay). */
  readonly delayMs?: number;
  /** soft-404 reference; omit to skip calibration (judge still applies login / denial / WAF / shell rules). */
  readonly baseline?: "random-probe" | FetchResult;
  readonly judge?: Omit<JudgeOptions, "requestedPath">;
  /** Called for every non-miss response; false drops it, {hit, data} keeps it with data for the caller. */
  readonly confirm?: (hit: DiscoveryHit) => boolean | { hit: boolean; data?: unknown } | Promise<boolean | { hit: boolean; data?: unknown }>;
  /** Called for every judged miss (hard 404/410 excepted) so the caller can keep leads by reason. */
  readonly onMiss?: (miss: DiscoveryMiss) => void;
}

export interface DiscoveryMiss {
  readonly url: string;
  readonly tag: string | undefined;
  readonly response: FetchResult;
  readonly verdict: Extract<Verdict, { kind: "miss" }>;
}

export interface DiscoveryHit {
  readonly url: string;
  readonly tag: string | undefined;
  readonly response: FetchResult;
  readonly verdict: Verdict;
  readonly data?: unknown;
}

export interface DiscoveryResult {
  readonly probed: number;
  readonly hits: DiscoveryHit[];
  /** The soft-404 reference when a single one was passed in (per-origin calibrations are not returned). */
  readonly soft: FetchResult | undefined;
}

export const discover = async (targets: readonly DiscoveryTarget[], opts: DiscoveryOptions = {}): Promise<DiscoveryResult> => {
  const concurrency = Number.isFinite(opts.concurrency) ? Math.max(1, Math.min(32, Math.floor(opts.concurrency!))) : 8;
  const softRefs = new Map<string, FetchResult | undefined>();
  const softOf = async (url: string): Promise<FetchResult | undefined> => {
    if (opts.baseline === undefined) return undefined;
    if (opts.baseline !== "random-probe") return opts.baseline;
    const origin = new URL(url).origin;
    if (!softRefs.has(origin)) softRefs.set(origin, await softBaseline(origin, { probes: 3, proxy: opts.proxy, timeoutMs: opts.timeoutMs, identity: opts.identity }));
    return softRefs.get(origin);
  };

  const hits: DiscoveryHit[] = [];
  let probed = 0, cursor = 0;
  const worker = async (): Promise<void> => {
    while (cursor < targets.length) {
      const t = targets[cursor++];
      if (!t) continue;
      const r = await request(t.url, { proxy: opts.proxy, timeoutMs: opts.timeoutMs, maxBytes: opts.maxBytes, headers: t.headers, identity: opts.identity });
      probed++;
      if (concurrency === 1 && opts.delayMs && opts.delayMs > 0) await new Promise((res) => setTimeout(res, opts.delayMs));
      // A hard 404/410 is a miss without consulting the judge (cheaper, and a real 404 page must not
      // read as "denied" when no baseline exists).
      if (r.status === 404 || r.status === 410) continue;
      const soft = await softOf(t.url);
      const v = judge(soft ? { soft } : {}, { ...r, url: t.url }, { ...(opts.judge ?? {}), requestedPath: new URL(t.url).pathname });
      if (v.kind === "miss") { opts.onMiss?.({ url: t.url, tag: t.tag, response: r, verdict: v }); continue; }
      const hit: DiscoveryHit = { url: t.url, tag: t.tag, response: r, verdict: v };
      const c = opts.confirm ? await opts.confirm(hit) : true;
      if (c === false) continue;
      if (typeof c === "object") { if (!c.hit) continue; if (c.data !== undefined) (hit as { data?: unknown }).data = c.data; }
      hits.push(hit);
    }
  };
  await Promise.all(Array.from({ length: Math.min(concurrency, targets.length) }, worker));
  return { probed, hits, soft: opts.baseline && opts.baseline !== "random-probe" ? opts.baseline : undefined };
};
