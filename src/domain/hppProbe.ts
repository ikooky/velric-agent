import { differential, type Variant } from "../strategies/differential.js";
import { writeArtifact } from "../core/artifacts.js";
import { charSimilarity, normalizeBody } from "../core/text.js";

/** HTTP Parameter Pollution: duplicate/segmented parameters whose combined
 *  effect escapes single-value validation. Detects parsers that concatenate
 *  (Tomcat), last-wins (PHP), first-wins (ASP), array-cast (Rails) by response
 *  differential. This file declares the encodings and the oracle (marker
 *  reflection / semantic change vs. the single-value baseline); baseline,
 *  admissibility and case records come from strategies/differential. */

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

const STRATEGIES: { name: string; encode: (p: string, v1: string, v2: string) => string }[] = [
  { name: "duplicate", encode: (p, v1, v2) => `${p}=${encodeURIComponent(v1)}&${p}=${encodeURIComponent(v2)}` },
  { name: "array-cast", encode: (p, v1, v2) => `${p}[]=${encodeURIComponent(v1)}&${p}[]=${encodeURIComponent(v2)}` },
  { name: "comma-split", encode: (p, v1, v2) => `${p}=${encodeURIComponent(v1 + "," + v2)}` },
  { name: "semicolon-split", encode: (p, v1, v2) => `${p}=${encodeURIComponent(v1 + ";" + v2)}` },
  { name: "percent-dot", encode: (p, v1, v2) => `${p}=${encodeURIComponent(v1)}%2E${encodeURIComponent(v2)}` },
];

/** Replace param `p` in the baseline query with `tail`, keeping every other param in order. */
const replaceTail = (baseUrl: string, p: string, tail: string): string => {
  const u = new URL(baseUrl);
  const keep = new URL(baseUrl).searchParams;
  const parts: string[] = [];
  for (const [k, v] of keep.entries()) if (k !== p) parts.push(`${encodeURIComponent(k)}=${encodeURIComponent(v)}`);
  parts.push(tail);
  u.search = "?" + parts.join("&");
  return u.toString();
};

export const probeHpp = async (input: HppInput): Promise<HppResult> => {
  const v1 = input.expectedValue ?? "1";
  const meta = new Map<string, { param: string; strategy: string; tail: string; url: string }>();
  const variants: Variant[] = [];
  for (const p of input.params) {
    for (const st of STRATEGIES) {
      const tail = st.encode(p, v1, MARKER);
      const url = replaceTail(input.baseUrl, p, tail);
      const name = `${p}:${st.name}`;
      meta.set(name, { param: p, strategy: st.name, tail, url });
      variants.push({ name, mutate: () => ({ url }) });
    }
  }

  const r = await differential(
    { url: input.baseUrl, headers: input.headers, identity: { kind: "cookie", value: input.cookie } },
    variants,
    {
      outputRoot: input.outputRoot,
      artifactName: "hpp_cases.json",
      proxy: input.proxy,
      timeoutMs: input.timeoutMs ?? 15_000,
      // HPP oracle: the second value was reflected, or the response diverged AND its status changed.
      oracle: ({ response, baseline }) => {
        const reflected = response.body.includes(MARKER);
        const sim = baseline?.body ? charSimilarity(normalizeBody(baseline.body), normalizeBody(response.body)) : 0;
        return { hit: reflected || (sim < SIM_MAX && response.status !== baseline?.status), note: reflected ? "marker reflected" : `sim=${sim.toFixed(3)}, status ${baseline?.status}→${response.status}` };
      },
      extra: (cases) => ({ probed: cases.length }),
    },
  );

  const baseQ = new URL(input.baseUrl).searchParams.toString();
  const baselineCase = (param: string, payloadTail: string): HppCase =>
    ({ url: input.baseUrl, param, strategy: "single", payloadTail, status: r.baseline?.status ?? 0, bodyPrefix: r.baseline?.body.slice(0, 120) ?? "", reflected: false });

  const toCase = (c: (typeof r.cases)[number]): HppCase => {
    const m = meta.get(c.variant)!;
    return { url: m.url, param: m.param, strategy: m.strategy, payloadTail: m.tail, status: c.status, bodyPrefix: c.bodyPrefix.slice(0, 120), reflected: c.bodyPrefix.includes(MARKER) || c.note === "marker reflected" };
  };
  const cases: HppCase[] = [baselineCase("(baseline)", baseQ), ...r.cases.map(toCase)];
  const findings: HppResult["findings"] = r.findings.map((c) => {
    const m = meta.get(c.variant)!;
    const sim = r.baseline?.body ? charSimilarity(normalizeBody(r.baseline.body), normalizeBody(c.bodyPrefix)) : 0;
    return { param: m.param, evidence: toCase(c), baseline: baselineCase(m.param, v1), strategy: m.strategy, sim };
  });

  const md = await writeArtifact(input.outputRoot, "hpp_findings.md", [
    "# HPP findings", "",
    ...findings.map((f) => `- **${f.param}** [${f.strategy}] sim=${f.sim.toFixed(3)} — marker reflected: \`${f.evidence.reflected}\`, status ${f.baseline.status}→${f.evidence.status}\n  - ${f.evidence.url.slice(0, 160)}`),
  ].join("\n"));
  return { probed: input.params.length * STRATEGIES.length, findings, cases, artifacts: [r.artifact, md] };
};
