import { request, type FetchResult, type RequestOptions, type Identity, ANON } from "../core/http.js";
import { judge, type Verdict, type Baseline, type JudgeOptions } from "../core/verdict.js";
import { writeJson } from "../core/artifacts.js";

/** The one differential loop every "send a variant, compare to baseline" command runs.
 *
 *  A command supplies: how to build the baseline request, the variants, and — if it has
 *  one — a module-specific oracle (error signature, timing, row count, reflected marker).
 *  The engine supplies: baseline collection, per-variant admissibility (core/verdict), the
 *  case record shape, and the artifact. Commands stop hand-rolling this loop. */

export interface RequestSpec {
  readonly url: string;
  readonly method?: string;
  readonly body?: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly identity?: Identity;
}

/** What the engine sends for one variant. Relative to the baseline spec unless overridden. */
export interface Variant {
  readonly name: string;
  /** Return the request for this variant. `spec` is the baseline spec. */
  readonly mutate: (spec: RequestSpec) => RequestSpec;
  /** Human-readable description of the change (for the case record). */
  readonly describe?: (spec: RequestSpec) => string;
}

export interface DifferentialCase {
  readonly variant: string;
  readonly request: string;
  readonly status: number;
  readonly ms: number;
  readonly bytes: number;
  readonly bodyPrefix: string;
  /** core/verdict's view of the response BEFORE any module oracle. */
  readonly verdict: Verdict;
  /** true when the module oracle fired (or, with no oracle, when verdict is a hit). */
  readonly finding: boolean;
  /** Module oracle's reason, when it fired. */
  readonly note?: string;
  /** Arbitrary data the module's oracle extracted from the FULL response (the engine keeps only a
   *  160-char bodyPrefix; a row count or a parsed code must be computed on the whole body). */
  readonly data?: unknown;
}

export interface DifferentialOptions {
  readonly outputRoot: string;
  readonly artifactName: string;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  readonly concurrency?: number;
  /** Which references to collect. `unchanged` = the baseline request itself (default true).
   *  `softRef` = an already-collected soft-404 reference (a caller looping over several targets
   *  calibrates once instead of paying the probe pair per call). */
  readonly baseline?: { readonly unchanged?: boolean; readonly soft?: boolean; readonly softRef?: FetchResult };
  readonly judge?: Omit<JudgeOptions, "requestedPath">;
  /**
   * Module-specific oracle. Runs only on ADMISSIBLE responses (judge did not name a
   * generic non-evidence shape) unless `onAny` is set — some oracles (time-blind, error
   * signature) must see 5xx responses that judge calls "error". May be async: an oracle
   * that runs the module's own confirmation reads awaits them here.
   */
  readonly oracle?: (ctx: { response: FetchResult; baseline: FetchResult | undefined; variant: Variant; request: RequestSpec; verdict: Verdict }) => boolean | { hit: boolean; note?: string; data?: unknown } | Promise<boolean | { hit: boolean; note?: string; data?: unknown }>;
  readonly oracleOnAny?: boolean;
  /** Called with every case in order; return extra fields to merge into the artifact. */
  readonly extra?: (cases: DifferentialCase[]) => Record<string, unknown>;
  /** Asked before every variant send; false stops the sweep (a command that counts its own
   *  confirmation reads against one request budget ends here — unsent variants get no case). */
  readonly maySend?: () => boolean;
  /** Awaited after the variant request is built and BEFORE it is sent — a command that reads
   *  resource state around a write captures its "before" reference here. */
  readonly beforeSend?: (request: RequestSpec, variant: Variant) => Promise<void> | void;
}

export interface DifferentialResult {
  readonly cases: DifferentialCase[];
  readonly findings: DifferentialCase[];
  readonly baseline: Timed | undefined;
  readonly soft: FetchResult | undefined;
  readonly artifact: { readonly path: string; readonly bytes: number };
}

const wire = (o: DifferentialOptions): RequestOptions => ({
  proxy: o.proxy, timeoutMs: o.timeoutMs, maxBytes: o.maxBytes, mode: "differential",
});

type Timed = FetchResult & { readonly ms: number };
const send = async (spec: RequestSpec, o: DifferentialOptions): Promise<Timed> => {
  const t0 = Date.now();
  const r = await request(spec.url, { ...wire(o), method: spec.method ?? "GET", body: spec.body, headers: spec.headers, identity: spec.identity ?? ANON });
  return { ...r, ms: Date.now() - t0 };
};

/** Collect baselines per the command's declaration. */
export const collectBaseline = async (spec: RequestSpec, o: DifferentialOptions): Promise<{ unchanged?: Timed; soft?: FetchResult }> => {
  const out: { unchanged?: Timed; soft?: FetchResult } = {};
  if (o.baseline?.unchanged !== false) out.unchanged = await send(spec, o);
  if (o.baseline?.softRef) { out.soft = o.baseline.softRef; return out; }
  if (o.baseline?.soft) {
    const origin = new URL(spec.url).origin;
    out.soft = await request(`${origin}/velric-${Date.now().toString(36)}-${Math.random().toString(36).slice(2, 8)}`, { ...wire(o), mode: "fetch" });
  }
  return out;
};

/** Decide whether a response may feed the module oracle. Generic non-evidence shapes
 *  (WAF, login, soft-404, shell, deniedish, redirect, transport error) are filtered here. */
export const admissible = (b: { unchanged?: FetchResult; soft?: FetchResult }, r: FetchResult, spec: RequestSpec, o: DifferentialOptions): Verdict => {
  const requestedPath = (() => { try { return new URL(spec.url).pathname; } catch { return undefined; } })();
  const baseline: Baseline = { unchanged: b.unchanged, soft: b.soft };
  return judge(baseline, { ...r, url: spec.url }, { ...o.judge, requestedPath });
};

export const differential = async (spec: RequestSpec, variants: readonly Variant[], o: DifferentialOptions): Promise<DifferentialResult> => {
  const base = await collectBaseline(spec, o);
  const cases: DifferentialCase[] = [];
  for (const variant of variants) {
    if (o.maySend && !o.maySend()) break; // budget exhausted: unsent variants get no case
    const v = variant.mutate(spec);
    if (o.beforeSend) await o.beforeSend(v, variant);
    const r = await send(v, o);
    const verdict = admissible(base, r, v, o);
    let finding = false;
    let note: string | undefined;
    let data: unknown;
    const verdictOk = verdict.kind === "hit";
    if (o.oracle && (verdictOk || o.oracleOnAny)) {
      const res = await o.oracle({ response: r, baseline: base.unchanged, variant, request: v, verdict });
      if (typeof res === "boolean") finding = res; else { finding = res.hit; note = res.note; data = res.data; }
    } else if (!o.oracle) {
      finding = verdictOk;
    }
    cases.push({
      variant: variant.name,
      request: variant.describe ? variant.describe(v) : v.url,
      status: r.status, ms: r.ms, bytes: r.bytes,
      bodyPrefix: r.body.slice(0, 160),
      verdict, finding, note, data,
    });
  }
  const findings = cases.filter((c) => c.finding);
  const artifact = await writeJson(o.outputRoot, o.artifactName, { cases, findings, ...(o.extra ? o.extra(cases) : {}) });
  return { cases, findings, baseline: base.unchanged, soft: base.soft, artifact };
};
