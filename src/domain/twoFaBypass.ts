import { request, type FetchResult } from "../core/http.js";
import { writeJson } from "../core/artifacts.js";
import { judge, classifyResponse } from "../core/verdict.js";
import { SessionJar } from "../core/credentials.js";

/** Two-factor bypass depth, measured against a live login flow: does the
 *  pre-OTP session already reach protected resources (step skip), does a
 *  used code work a second time (replay), and does the verify response set a
 *  long-lived trust cookie with weak attributes. Needs real credentials; the
 *  current OTP is optional (skip+replay still measurable without it, replay
 *  only with --code). "Reached protected content" and "the code was accepted"
 *  are core/verdict decisions: a 200 login wall is neither. */

export interface TwoFaInput {
  readonly loginUrl: string;
  readonly verifyUrl: string;
  readonly protectedUrl: string;
  readonly bodyTemplate: string;
  readonly user: string;
  readonly pass: string;
  /** Current valid OTP code, enables the replay test. */
  readonly code?: string;
  readonly outputRoot: string;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly headers?: Record<string, string>;
  /** JSON field of the login response holding the second-factor tmp token (dotted path). */
  readonly tokenField?: string;
  /** Separate body template for the verify call ({CODE}, {TMP}); defaults to the login template. */
  readonly verifyTemplate?: string;
}

export type TwoFaVerdict = "bypass" | "reusable" | "safe" | "inconclusive";

export interface TwoFaProbe {
  readonly name: string;
  readonly status: number;
  readonly verdict: TwoFaVerdict;
  readonly evidence: string;
}

export interface TwoFaResult {
  readonly otpStepDetected: boolean;
  readonly probes: TwoFaProbe[];
  readonly exploitable: boolean;
  readonly artifacts: { path: string; bytes: number }[];
}

/** Wording of a second-factor challenge (module-specific). */
const OTP_MARKERS = /(otp|2fa|two-factor|verify|verification code|authenticator|one-time)/i;

const fill = (tpl: string, user: string, pass: string, code?: string, tmp?: string): string => tpl.replaceAll("{USER}", user).replaceAll("{PASS}", pass).replaceAll("{CODE}", code ?? "").replaceAll("{TMP}", tmp ?? "");

const dig = (body: string, path: string): string => {
  try {
    let cur: unknown = JSON.parse(body);
    for (const key of path.split(".")) cur = (cur as Record<string, unknown> | undefined)?.[key];
    return typeof cur === "string" ? cur : "";
  } catch { return ""; }
};

/** Body wording of a rejected code (module-specific; classifyResponse's
 *  bad-cred text rule is login/register-only and a 200 "invalid code" is unknown there). */
const CODE_REJECTED = /invalid|incorrect|wrong|expired|already used|no match|does not match/i;

/** Did this answer grant what was asked (protected content / code accepted)?
 *  A wall (login page, redirect, denial, shell, WAF) or an explicit
 *  bad-credential answer is not a grant. */
const granted = (r: FetchResult, requestedPath?: string): { ok: boolean; why: string } => {
  const j = judge({}, r, { requestedPath });
  if (j.kind === "miss") return { ok: false, why: `${j.reason}: ${j.evidence}` };
  if (classifyResponse(r, { kind: "otp" }) === "bad-cred") return { ok: false, why: `${r.status} with bad-credential text` };
  if (CODE_REJECTED.test(r.body.slice(0, 400)) && !/token|session/i.test(r.body)) return { ok: false, why: `${r.status} with rejected-code text` };
  return { ok: true, why: j.evidence };
};

export const probeTwoFaBypass = async (input: TwoFaInput): Promise<TwoFaResult> => {
  const jar = new SessionJar();
  let tmpToken = "";
  const hdrs = (): Record<string, string> => ({ "content-type": input.bodyTemplate.trim().startsWith("{") ? "application/json" : "application/x-www-form-urlencoded", ...(input.headers ?? {}) });
  const doCall = async (url: string, method: string, body?: string, bearer = false): Promise<FetchResult> => {
    const h: Record<string, string> = { ...hdrs(), ...jar.headers(url) };
    if (bearer && tmpToken) h.authorization = `Bearer ${tmpToken}`;
    const r = await request(url, { method, body, headers: h, proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 512 * 1024 });
    if (r.setCookies?.length) jar.update(url, r.setCookies);
    if (r.headers.location) jar.update(new URL(r.headers.location, url).href, r.setCookies ?? []);
    return r;
  };

  const login = await doCall(input.loginUrl, "POST", fill(input.bodyTemplate, input.user, input.pass));
  if (input.tokenField) tmpToken = dig(login.body, input.tokenField);
  // Some stacks answer 401 with an OTP-required body plus the tmp token — accept any non-transport status.
  // But a page that merely EXPLAINS the OTP step while being a login wall is not a challenge.
  const loginJ = judge({}, login);
  const loginWhy = loginJ.kind === "miss" ? loginJ.reason : "";
  const otpStepDetected = login.status > 0 && login.status < 500 && OTP_MARKERS.test(login.body) && loginWhy !== "login-page";
  const probes: TwoFaProbe[] = [];

  // 1) step skip — the pre-OTP session hits protected content directly.
  const direct = await doCall(input.protectedUrl, "GET", undefined, true);
  const directJ = granted(direct, new URL(input.protectedUrl).pathname);
  probes.push({ name: "otp-step-skip", status: direct.status, verdict: directJ.ok ? "bypass" : "safe", evidence: directJ.ok ? "protected resource fully served before OTP completion" : `blocked (${directJ.why})` });

  // 2) optional: 2FA state flip via API — common endpoints expose a
  //    "disable"/status view that the pre-OTP session may already reach.
  const statusProbe = await doCall(`${new URL(input.verifyUrl).origin}/api/2fa/status`, "GET");
  const statusJ = granted(statusProbe, "/api/2fa/status");
  if (statusJ.ok) probes.push({ name: "2fa-status-readable", status: statusProbe.status, verdict: "inconclusive", evidence: statusProbe.body.slice(0, 160) });

  // 3) replay with a supplied live code.
  if (input.code) {
    const verifyBody = fill(input.verifyTemplate ?? input.bodyTemplate, input.user, input.pass, input.code, tmpToken);
    const first = await doCall(input.verifyUrl, "POST", verifyBody);
    const firstJ = granted(first);
    const second = await doCall(input.verifyUrl, "POST", verifyBody);
    const secondJ = granted(second);
    probes.push({ name: "otp-replay", status: second.status, verdict: firstJ.ok && secondJ.ok ? "reusable" : "safe", evidence: `first ${first.status}${firstJ.ok ? "" : ` (${firstJ.why})`}, second ${second.status}${secondJ.ok ? "" : ` (${secondJ.why})`}` });
    const trust = first.setCookies?.find((c) => /remember|trust|device/i.test(c));
    if (trust) probes.push({ name: "trust-cookie", status: first.status, verdict: "inconclusive", evidence: trust.slice(0, 120) });
  } else {
    probes.push({ name: "otp-replay", status: 0, verdict: "inconclusive", evidence: "supply --code to test replay" });
  }

  const exploitable = probes.some((p) => p.verdict === "bypass" || p.verdict === "reusable");
  const artifact = await writeJson(input.outputRoot, "2fa_bypass.json", { loginUrl: input.loginUrl, otpStepDetected, probes, exploitable });
  return { otpStepDetected, probes, exploitable, artifacts: [artifact] };
};
