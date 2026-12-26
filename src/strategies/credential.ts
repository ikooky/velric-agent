/**
 * strategies/credential — the serial credential-attempt loop shared by cred-brute and spray.
 *
 * Shape: for each candidate (in order, one at a time, optional inter-attempt delay) build the body
 * from a template, POST it, classify the response with core/verdict.classifyResponse, record a case,
 * and honour the stop rules: a throttle / lockout / captcha ENDS the run for that user (spray) or
 * is tallied (brute); a valid credential ends the run for that user.
 *
 * The caller owns: the pair ordering (brute: all pairs; spray: per-user budget), the output shape,
 * and the artifacts. There is exactly one semantic classifier (core/verdict) — no module keeps a
 * private "200 without bad words = valid" copy.
 */
import { request, type FetchResult, type RequestOptions } from "../core/http.js";
import { classifyResponse, type AuthSemantic, type Response } from "../core/verdict.js";

export interface CredentialAttempt {
  readonly user: string;
  readonly pass: string;
  readonly body: string;
}

export interface CredentialCase {
  readonly user: string;
  readonly pass: string;
  readonly status: number;
  readonly semantic: AuthSemantic;
  readonly ms: number;
  readonly bodyPrefix: string;
}

export interface CredentialRunOptions {
  readonly url: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly maxBytes?: number;
  readonly identity?: RequestOptions["identity"];
  readonly delayMs?: number;
  /** Called after every classified case; return "stop" to end the run for the current user, "abort" to end everything. */
  readonly after?: (c: CredentialCase, r: FetchResult | undefined) => "continue" | "stop" | "abort" | Promise<"continue" | "stop" | "abort">;
}

export interface CredentialRunResult {
  readonly cases: readonly CredentialCase[];
  readonly semantics: Record<string, number>;
  readonly throttled: boolean;
  readonly aborted: boolean;
}

const TRANSPORT_FAILURE: Response = { status: 0, body: "", bytes: 0, contentType: "", headers: {}, finalUrl: "", complete: false, truncated: false };

const STOP_SEMANTICS: ReadonlySet<AuthSemantic> = new Set(["rate-limited", "locked", "captcha"]);

export const runCredentials = async (attempts: readonly CredentialAttempt[], opts: CredentialRunOptions): Promise<CredentialRunResult> => {
  const cases: CredentialCase[] = [];
  let aborted = false;
  for (const a of attempts) {
    const t0 = Date.now();
    let r: FetchResult | undefined;
    try {
      r = await request(opts.url, { method: "POST", body: a.body, headers: { "content-type": "application/json", ...(opts.headers ?? {}) }, proxy: opts.proxy, timeoutMs: opts.timeoutMs ?? 10000, maxBytes: opts.maxBytes, identity: opts.identity });
    } catch { /* transport failure → "error" */ }
    const semantic = classifyResponse(r ?? TRANSPORT_FAILURE, { kind: "login" });
    const status = r?.status ?? 0; const body = r?.body ?? "";
    const c: CredentialCase = { user: a.user, pass: a.pass, status, semantic, ms: Date.now() - t0, bodyPrefix: body.slice(0, 80) };
    cases.push(c);
    const decision = opts.after ? await opts.after(c, r) : "continue";
    if (decision === "abort") { aborted = true; break; }
    if (decision === "stop") break;
    if (opts.delayMs && opts.delayMs > 0) await new Promise((r) => setTimeout(r, opts.delayMs));
  }
  const semantics: Record<string, number> = {};
  for (const c of cases) semantics[c.semantic] = (semantics[c.semantic] ?? 0) + 1;
  return { cases, semantics, throttled: cases.some((c) => STOP_SEMANTICS.has(c.semantic)), aborted };
};

/** Map the shared semantic onto spray's output vocabulary (field names frozen). */
export const sprayClassOf = (s: AuthSemantic): "ok" | "bad-cred" | "locked" | "throttled" | "captcha" | "error" =>
  s === "auth-ok" ? "ok" : s === "rate-limited" ? "throttled" : s === "unknown" ? "bad-cred" : s;
