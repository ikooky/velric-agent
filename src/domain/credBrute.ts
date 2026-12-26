import { writeArtifact } from "../core/artifacts.js";
import { runCredentials, type CredentialCase } from "../strategies/credential.js";

/** Credential brute-force surface: bounded dictionary spray against a login
 *  endpoint with per-response semantic classification (auth-ok / bad-cred /
 *  rate-limited / locked / captcha). Detects valid credentials by response
 *  divergence and measures throttle presence across the run. */

export interface CredInput {
  readonly url: string;
  readonly bodyTemplate: string;
  readonly outputRoot: string;
  /** candidate credentials: [{user, pass}] — bounded to maxPairs */
  readonly pairs: readonly { user: string; pass: string }[];
  readonly maxPairs?: number;
  readonly cookie?: string;
  readonly headers?: Record<string, string>;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  /** delay ms between attempts (default 0) */
  readonly delayMs?: number;
}
export interface CredCase {
  readonly user: string;
  readonly pass: string;
  readonly status: number;
  readonly semantic: "auth-ok" | "bad-cred" | "rate-limited" | "locked" | "captcha" | "error" | "unknown";
  readonly ms: number;
  readonly bodyPrefix: string;
}
export interface CredResult {
  readonly tried: number;
  readonly valid: CredCase[];
  readonly semantics: Record<string, number>;
  readonly throttled: boolean;
  readonly cases: CredCase[];
  readonly artifacts: { path: string; bytes: number }[];
}

export const probeCredBrute = async (input: CredInput): Promise<CredResult> => {
  const pairs = input.pairs.slice(0, input.maxPairs ?? 200);
  // Serial attempts, one shared semantic classifier (core/verdict); throttling / lockout / captcha
  // is tallied, not acted on — the brute-force caller reads `throttled` and decides.
  const { cases: run, semantics, throttled } = await runCredentials(
    pairs.map((p) => ({ user: p.user, pass: p.pass, body: input.bodyTemplate.replaceAll("{USER}", p.user).replaceAll("{PASS}", p.pass) })),
    { url: input.url, headers: input.headers, proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10000, delayMs: input.delayMs, identity: { kind: "cookie" as const, value: input.cookie } },
  );
  const cases: CredentialCase[] = [...run];
  const valid = cases.filter((c) => c.semantic === "auth-ok");
  const artifacts = [
    await writeArtifact(input.outputRoot, "cred_cases.json", JSON.stringify(cases, null, 2)),
    await writeArtifact(input.outputRoot, "cred_brute.md", ["# Credential brute-force", "", `tried: ${cases.length}, valid: ${valid.length}, throttled: ${throttled}`, "", ...valid.map(v => `- **VALID ${v.user} / ${v.pass}** (${v.status}, ${v.ms}ms)`)].join("\n")),
  ];
  return { tried: cases.length, valid, semantics, throttled, cases, artifacts };
};
