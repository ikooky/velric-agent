import { request, type FetchResult } from "../core/http.js";
import { normalizeBody, charSimilarity } from "../core/text.js";
import { judge } from "../core/verdict.js";
import { writeJson, writeArtifact } from "../core/artifacts.js";

/** HTTP Parameter Pollution: duplicate/segmented parameters whose
 *  combined effect escapes single-value validation. Detects parsers
 *  that concatenate (Tomcat), last-wins (PHP), first-wins (ASP),
 *  array-cast (Rails) by response differential. The marker-reflection and
 *  similarity-vs-baseline rules are module-local; whether a response is real
 *  content (not a login wall echoing the query, a WAF block page or a soft-404)
 *  is decided by core/verdict. */

export interface HppInput {
  readonly baseUrl: string;
  /** query params discovered via mine-params/merge-params */
  readonly params: readonly string[];
  readonly outputRoot: string;
  readonly expectedValue?: string;
  readonly cookie?: string;
  readonly headers?: Record<string, string>;
  readonly proxy?: string;
  readonly timeoutMs?: number;
}
export interface HppCase {
  readonly url: string;
  readonly param: string;
  readonly strategy: string;
  readonly payloadTail: string;
  readonly status: number;
  readonly bodyPrefix: string;
  readonly reflected: boolean;
}
export interface HppResult {
  readonly probed: number;
  /** params whose multi-value encoding changed the response semantics */
  readonly findings: { param: string; evidence: HppCase; baseline: HppCase; strategy: string; sim: number }[];
  readonly cases: HppCase[];
  readonly artifacts: { path: string; bytes: number }[];
}

/** Below this similarity to the single-value baseline the response changed enough to count. */
const SIM_MAX = 0.92;
const MARKER = "HPP_MARKER_2";

const sig = async (u: string, cookie?: string, headers?: Record<string, string>, proxy?: string, timeoutMs?: number): Promise<FetchResult> =>
  request(u, { headers, proxy, timeoutMs: timeoutMs ?? 15000, identity: { kind: "cookie", value: cookie } as const });

export const probeHpp = async (input: HppInput): Promise<HppResult> => {
  const base = new URL(input.baseUrl);
  const strategies: { name: string; encode: (p: string, v1: string, v2: string) => string }[] = [
    { name: "duplicate", encode: (p, v1, v2) => `${p}=${encodeURIComponent(v1)}&${p}=${encodeURIComponent(v2)}` },
    { name: "array-cast", encode: (p, v1, v2) => `${p}[]=${encodeURIComponent(v1)}&${p}[]=${encodeURIComponent(v2)}` },
    { name: "comma-split", encode: (p, v1, v2) => `${p}=${encodeURIComponent(v1 + "," + v2)}` },
    { name: "semicolon-split", encode: (p, v1, v2) => `${p}=${encodeURIComponent(v1 + ";" + v2)}` },
    { name: "percent-dot", encode: (p, v1, v2) => `${p}=${encodeURIComponent(v1)}%2E${encodeURIComponent(v2)}` },
  ];
  const v1 = input.expectedValue ?? "1";
  const v2 = MARKER;
  const toCase = (r: FetchResult, url: string, param: string, strategy: string, tail: string): HppCase =>
    ({ url, param, strategy, payloadTail: tail, status: r.status, bodyPrefix: r.body.slice(0, 120), reflected: r.body.includes(v2) });
  const cases: HppCase[] = [];
  // baseline: single value
  const baseQ = base.searchParams.toString();
  const baseline = await sig(input.baseUrl, input.cookie, input.headers, input.proxy, input.timeoutMs);
  cases.push(toCase(baseline, input.baseUrl, "(baseline)", "single", baseQ));
  const findings: HppResult["findings"] = [];
  const requestedPath = base.pathname;
  // A response only counts when judge says it is real content relative to the single-value baseline:
  // a login wall that echoes the query string into its form, a WAF block page, a soft-404 or a
  // redirect are all "different from baseline" by construction and are never pollution evidence.
  const admissible = (r: FetchResult, url: string): boolean => judge({ unchanged: baseline }, r, { requestedPath }).kind === "hit";
  for (const p of input.params) {
    for (const st of strategies) {
      const u = new URL(input.baseUrl);
      u.search = "";
      const keep = new URL(input.baseUrl).searchParams;
      const parts: string[] = [];
      for (const [k, v] of keep.entries()) if (k !== p) parts.push(`${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
      parts.push(st.encode(p, v1, v2));
      u.search = "?" + parts.join("&");
      const r = await sig(u.toString(), input.cookie, input.headers, input.proxy, input.timeoutMs);
      const c = toCase(r, u.toString(), p, st.name, parts.slice(-1)[0] ?? "");
      cases.push(c);
      if (!admissible(r, u.toString())) continue;
      const sim = charSimilarity(normalizeBody(baseline.body), normalizeBody(r.body));
      // 同参数基线差异显著 + 第二值被反射/或语义变化(405→200等) = 污染生效
      if (c.reflected || (sim < SIM_MAX && r.status !== baseline.status)) {
        findings.push({ param: p, evidence: c, baseline: { url: input.baseUrl, param: p, strategy: "single", payloadTail: v1, status: baseline.status, bodyPrefix: baseline.body.slice(0, 120), reflected: false }, strategy: st.name, sim });
      }
    }
  }
  const artifacts = [
    await writeJson(input.outputRoot, "hpp_cases.json", cases),
    await writeArtifact(input.outputRoot, "hpp_findings.md", ["# HPP findings", "", ...findings.map(f => `- **${f.param}** [${f.strategy}] sim=${f.sim.toFixed(3)} — marker reflected: \`${f.evidence.reflected}\`, status ${f.baseline.status}→${f.evidence.status}\n  - ${f.evidence.url.slice(0, 160)}`)].join("\n")),
  ];
  return { probed: input.params.length * strategies.length, findings, cases, artifacts };
};
