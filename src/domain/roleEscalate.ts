import { differential, collectBaseline, type Variant } from "../strategies/differential.js";
import { request } from "../core/http.js";
import { normalizeBody, charSimilarity } from "../core/text.js";
import { writeArtifact, writeJson } from "../core/artifacts.js";

/** Privilege-escalation parameter probe: role/admin/admin flag params that,
 *  when set by a low-priv session (or anonymous), change the response
 *  semantics — self-registration role injection, profile-update admin flag,
 *  API role claim. This file declares the role fields/values, the echo-type
 *  control and the rejection-wording rule; whether the API ANSWERED (not a
 *  login page / redirect, denial body, SPA shell, WAF page or transport error)
 *  is decided per variant by strategies/differential (core/verdict). */

export interface RoleInput {
  readonly url: string;
  readonly method?: string;
  readonly bodyTemplate?: string;
  /** uniquify: replace {UNIQ} placeholder per request (defeats uniqueness validation on e.g. email) */
  readonly uniquify?: boolean;
  readonly outputRoot: string;
  readonly cookie?: string;
  readonly headers?: Record<string, string>;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  /** extra field names to test beyond defaults */
  readonly fields?: readonly string[];
}
export interface RoleCase {
  readonly field: string;
  readonly value: string;
  readonly status: number;
  readonly bodyPrefix: string;
  readonly accepted: boolean;
  readonly sim: number;
}
export interface RoleResult {
  readonly probed: number;
  readonly findings: { field: string; value: string; status: number; evidence: string }[];
  readonly cases: RoleCase[];
  readonly artifacts: { path: string; bytes: number }[];
}

const ROLE_FIELDS = ["role", "roles", "isAdmin", "is_admin", "admin", "adminFlag", "privilege", "privileges", "permissions", "perms", "userType", "user_type", "accountType", "account_type", "level", "accessLevel", "access_level", "groupId", "group_id", "team", "authorities", "claims", "scope"];
const ROLE_VALUES = ["admin", "administrator", "root", "superuser", "1", "true", "100", "*"];
/** The API's own validation wording for a rejected field (JSON body semantics). Module rule. */
const REJECTED = /invalid|not allowed|unknown field|unprocessable/i;
const SIM_MAX = 0.95;

export const probeRoleEscalation = async (input: RoleInput): Promise<RoleResult> => {
  const method = input.method ?? "POST";
  const fields = [...new Set([...(input.fields ?? []), ...ROLE_FIELDS])];
  const identity = { kind: "cookie", value: input.cookie } as const;
  let template: Record<string, unknown> = {};
  try { if (input.bodyTemplate) template = JSON.parse(input.bodyTemplate) as Record<string, unknown>; } catch { /* raw */ }
  let seq = 0;
  const uniq = (body: string): string => input.uniquify ? body.replaceAll("{UNIQ}", `${Date.now()}-${seq++}`) : body;
  const specFor = (body: string | undefined) => ({ url: input.url, method, body, headers: input.bodyTemplate || body ? { "content-type": "application/json", ...(input.headers ?? {}) } : input.headers, identity });
  const engine = { outputRoot: input.outputRoot, artifactName: "role_cases.json", proxy: input.proxy, timeoutMs: input.timeoutMs ?? 15_000, baseline: { unchanged: false as const, soft: false as const } };

  const baseSpec = specFor(uniq(input.bodyTemplate ?? "{}"));
  // The baseline is a served reference for the similarity rule, NOT an "unchanged" reference for judge:
  // an ignored field answers the same content and must still count as "accepted" (it is only a non-finding).
  const base = await collectBaseline(baseSpec, { ...engine, baseline: { unchanged: true, soft: false } });
  const baseline = base.unchanged ?? { status: 0, body: "", bytes: 0 };
  // 回显型API对照: 无意义字段同样被接受+响应变化 → 响应差异只反映"字段被存储", 不反映权限语义 (module rule)
  const controlPayload = uniq(JSON.stringify({ ...template, zzqq_nonsense_probe: "1" }));
  const control = await request(input.url, specFor(controlPayload));
  const controlSim = charSimilarity(normalizeBody(baseline.body), normalizeBody(control.body));
  const echoLike = controlSim < SIM_MAX; // 对照字段也导致分叉 = 回显型, 提高报告门槛

  const variants: Variant[] = fields.flatMap((f) => ROLE_VALUES.map((v) => ({
    name: `${f}=${v}`,
    mutate: () => specFor(uniq(JSON.stringify({ ...template, [f]: v === "true" ? true : v === "1" || v === "100" ? Number(v) : v }))),
  })));

  const r = await differential(baseSpec, variants, {
    ...engine,
    // Module oracle on top of core/verdict: the API's own rejection wording (JSON body semantics).
    // It runs on EVERY response so each case carries a full record (a login page / redirect / shell is
    // "not accepted", never a missing row) and `sim` is computed on the FULL body (the engine keeps a prefix).
    oracleOnAny: true,
    oracle: ({ response, variant, verdict }) => {
      const [f, v] = [variant.name.slice(0, variant.name.lastIndexOf("=")), variant.name.slice(variant.name.lastIndexOf("=") + 1)];
      const sim = baseline.body ? charSimilarity(normalizeBody(baseline.body), normalizeBody(response.body)) : 0;
      const rejected = REJECTED.test(response.body.slice(0, 500));
      const accepted = verdict.kind === "hit" && !rejected;
      const record: RoleCase = { field: f, value: v, status: response.status, bodyPrefix: response.body.slice(0, 120), accepted, sim };
      return { hit: accepted, note: rejected ? "rejected by API wording" : accepted ? `sim=${sim.toFixed(3)}` : verdict.kind === "miss" ? verdict.reason : undefined, data: record };
    },
  });

  const cases: RoleCase[] = r.cases.map((c) => c.data as RoleCase);
  // 接受 + 响应语义变化 = 提权注入候选; 回显型API要求更强信号(状态码变化或值被显式回显)
  // 回显型API: 值被存储只代表存储语义; 可信信号 = 状态码变化 或 权威结论词(非字段名回显)
  const findings: RoleResult["findings"] = r.findings.flatMap((c) => {
    const k = c.data as RoleCase;
    if (!(echoLike ? c.status !== baseline.status : k.sim < SIM_MAX)) return [];
    return [{ field: k.field, value: k.value, status: c.status, evidence: echoLike ? `echo-type API: status ${baseline.status}→${c.status} on role field injection` : `field accepted (${c.status}), response diverged from baseline (sim=${k.sim.toFixed(3)}) — role semantics likely applied` }];
  });

  const artifacts = [
    // The engine's per-case record is replaced by the module's document (same file name).
    await writeJson(input.outputRoot, "role_cases.json", cases),
    await writeArtifact(input.outputRoot, "role_findings.md", ["# Privilege escalation surface", "", ...findings.map(f => `- **${f.field}=${f.value}** — ${f.evidence}`)].join("\n") || "# Privilege escalation surface\n\n- no accepted role field variants"),
  ];
  return { probed: cases.length, findings, cases, artifacts };
};
