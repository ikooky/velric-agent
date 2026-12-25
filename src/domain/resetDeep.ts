import { request as requestHttp, type FetchResult } from "../core/http.js";
import { writeJson } from "../core/artifacts.js";
import { judge } from "../core/verdict.js";

/** Password-reset depth beyond "does it send mail": host-header poisoning,
 *  email-alias bypass, token shape/entropy analysis (uuid4 vs sequential vs
 *  timestamped vs JWT — the predictable kinds), token reuse after a completed
 *  reset, and Referer leakage of the token-bearing URL to third-party hosts.
 *  "Accepted" is a verdict, not a status: a 200 that is a login wall, a WAF
 *  page or a soft-404 is not acceptance, and a 302 to the login page is not
 *  a completed reset or a successful login. */

export interface ResetInput {
  /** Reset request endpoint; body template carries {EMAIL}. */
  readonly requestUrl: string;
  readonly bodyTemplate: string;
  readonly email: string;
  readonly outputRoot: string;
  /** Token from the delivered mail — unlocks shape analysis, reuse and referer checks. */
  readonly token?: string;
  /** Reset-submit URL template carrying {TOKEN} and {PASS}. */
  readonly submitUrl?: string;
  /** Login URL template carrying {EMAIL} and {PASS}, used to prove the new password. */
  readonly loginUrl?: string;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly headers?: Record<string, string>;
}

export type ResetVerdict = "poison-suspect" | "alias-accepted" | "reusable" | "predictable" | "safe" | "inconclusive";

export interface ResetProbe {
  readonly name: string;
  readonly status: number;
  readonly verdict: ResetVerdict;
  readonly evidence: string;
}

export interface ResetResult {
  readonly baseline: number;
  readonly probes: ResetProbe[];
  readonly tokenShape?: string;
  readonly refererHosts: string[];
  readonly artifacts: { path: string; bytes: number }[];
}

const contentTypeOf = (tpl: string): string => (tpl.trim().startsWith("{") ? "application/json" : "application/x-www-form-urlencoded");
const HOST_CANARY = "velric-poison.test";

const analyseToken = (token: string): { shape: string; verdict: ResetVerdict } => {
  if (/^eyJ[\w-]+\.[\w-]+\.[\w-]*$/.test(token)) return { shape: `JWT (${token.length} chars)`, verdict: "predictable" };
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(token)) return { shape: `uuid-v4 (${token.length})`, verdict: "safe" };
  if (/^[0-9a-f]{8}-[0-9a-f]{4}-1[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(token)) return { shape: `uuid-v1 timestamped (${token.length})`, verdict: "predictable" };
  if (/^\d{10,13}$/.test(token)) {
    const n = Number(token.length === 13 ? Number(token) / 1000 : token);
    const plausible = n > 1_500_000_000 && n < 2_500_000_000;
    return { shape: `numeric${token.length === 13 ? " (epoch ms)" : ""}`, verdict: plausible ? "predictable" : "inconclusive" };
  }
  const hexTs = /^([0-9a-f]{8})[0-9a-f]{0,7}$/i.exec(token);
  // Only a short value (timestamp + small suffix) is a timestamped token; a
  // 32–64 char random hex whose first 8 chars happen to fall in the epoch
  // range (~50% of all such tokens) is not.
  if (hexTs && token.length <= 15) {
    const secs = parseInt(hexTs[1] ?? "0", 16);
    if (secs > 1_500_000_000 && secs < 2_500_000_000) return { shape: `hex timestamp prefix (${token.length})`, verdict: "predictable" };
  }
  if (/^[0-9a-f]{32,64}$/i.test(token)) return { shape: `hex ${token.length}`, verdict: "safe" };
  if (/^[A-Za-z0-9_-]{22}$/.test(token)) return { shape: `base64url 128-bit (${token.length})`, verdict: "safe" };
  return { shape: `opaque ${token.length} chars`, verdict: token.length < 16 ? "predictable" : "inconclusive" };
};

/** Did the application accept this request as a real reset request? Decided by
 *  core/verdict: a wall (login page, WAF, shell, denial, redirect) is not
 *  acceptance, whatever its status. The honest request is the baseline. */
const acceptedLike = (baseline: FetchResult, r: FetchResult): { accepted: boolean; why: string } => {
  const j = judge({ unchanged: baseline }, r);
  if (j.kind === "hit") return { accepted: true, why: j.evidence };
  // "same as the honest request" is exactly what poisoning looks like: the
  // server queued the canary request exactly as it queued the real one.
  if (j.reason === "same-as-baseline") return { accepted: true, why: j.evidence };
  if (j.reason === "deniedish-200" || j.reason === "login-page" || j.reason === "shell-page" || j.reason === "soft-404") return { accepted: false, why: `${r.status} ${j.reason}` };
  if (j.reason === "waf-blocked") return { accepted: false, why: `${r.status} waf-blocked (${j.waf ?? "waf"})` };
  if (j.reason === "login-redirect" || j.reason === "redirect") return { accepted: false, why: `${r.status} redirect → ${r.headers.location ?? r.finalUrl ?? "?"}` };
  return { accepted: false, why: j.evidence };
};

export const probeResetDeep = async (input: ResetInput): Promise<ResetResult> => {
  const ct = contentTypeOf(input.bodyTemplate);
  const hdrs = (extra?: Record<string, string>): Record<string, string> => ({ "content-type": ct, ...(input.headers ?? {}), ...(extra ?? {}) });
  const isJson = ct.includes("json");
  // Wire policy preserved from before the codemod: content-type and the
  // caller's headers always win over whatever the per-call options carry.
  const get = (url: string, o: { method?: string; body?: string; headers: Record<string, string>; proxy?: string; timeoutMs?: number; maxBytes?: number }): Promise<FetchResult> => requestHttp(url, { ...o, headers: { "content-type": ct, ...(input.headers ?? {}), ...o.headers } });
  const send = async (extra?: Record<string, string>, email = input.email): Promise<FetchResult> => requestHttp(input.requestUrl, { method: "POST", body: input.bodyTemplate.replaceAll("{EMAIL}", isJson ? email : encodeURIComponent(email)), headers: hdrs(extra), proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 256 * 1024 });

  const baseline = await send();
  const probes: ResetProbe[] = [];
  // The honest request must itself reach the application; otherwise nothing
  // below (canaries, alias) can be read as "accepted".
  const baselineAccepted = acceptedLike(baseline, baseline).accepted;

  // Host-header poisoning: same request must carry the attacker host into the
  // delivered link. Measured as "request still accepted" — the link itself
  // lives in the mail (host-poison covers reflection separately).
  const xfh = await send({ "x-forwarded-host": HOST_CANARY });
  const xfhOk = baselineAccepted && acceptedLike(baseline, xfh).accepted;
  probes.push({ name: "host-header-poison", status: xfh.status, verdict: xfhOk ? "poison-suspect" : "safe", evidence: xfhOk ? `x-forwarded-host canary answered ${xfh.status} (baseline ${baseline.status})` : `canary not accepted like the baseline: ${acceptedLike(baseline, xfh).why}` });
  const hostHdr = await send({ host: HOST_CANARY });
  const hostOk = baselineAccepted && acceptedLike(baseline, hostHdr).accepted;
  probes.push({ name: "host-header-raw", status: hostHdr.status, verdict: hostOk ? "poison-suspect" : "safe", evidence: hostOk ? `Host: ${HOST_CANARY} answered ${hostHdr.status}` : `raw Host not accepted like the baseline: ${acceptedLike(baseline, hostHdr).why}` });

  // Email alias: +tag must not change the account but often bypasses the
  // "already requested" throttle. Only a real acceptance counts — a 2xx wall does not.
  const [local, domain] = input.email.split("@");
  const alias = `${local}+velric@${domain ?? "example.com"}`;
  const aliasRes = await send(undefined, alias);
  const aliasOk = acceptedLike(baseline, aliasRes).accepted;
  probes.push({ name: "email-alias", status: aliasRes.status, verdict: aliasOk ? "alias-accepted" : "safe", evidence: aliasOk ? `${alias} → ${aliasRes.status}` : `${alias} → ${aliasRes.status} (${acceptedLike(baseline, aliasRes).why})` });

  let tokenShape: string | undefined;
  const refererHosts: string[] = [];
  if (input.token) {
    const a = analyseToken(input.token);
    tokenShape = a.shape;
    probes.push({ name: "token-shape", status: 0, verdict: a.verdict, evidence: a.shape });
    if (input.submitUrl) {
      const resetUrl = input.submitUrl.replaceAll("{TOKEN}", encodeURIComponent(input.token));
      const page = await get(resetUrl, { headers: input.headers ?? {}, proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 512 * 1024 });
      // A token URL that lands on a login wall did not reach the reset form.
      const pageJ = judge({}, page, { requestedPath: new URL(resetUrl).pathname });
      const pageOk = pageJ.kind === "hit";
      for (const m of page.body.matchAll(/(?:src|href)="(https?:\/\/[^"/]+)/g)) {
        const host = m[1]?.replace(/^https?:\/\//, "");
        if (host && !refererHosts.includes(host)) refererHosts.push(host);
      }
      if (refererHosts.length) probes.push({ name: "referer-leak-surface", status: page.status, verdict: pageOk ? "inconclusive" : "safe", evidence: pageOk ? `token URL loads ${refererHosts.length} third-party host(s)` : `token URL did not reach the reset form (${pageJ.kind === "miss" ? pageJ.reason : "ok"})` });

      // Reuse: complete the reset once, log in, complete it again with the
      // same token, log in with the second password. A reset that bounced or
      // a login that landed on the login page is not a success.
      if (input.loginUrl) {
        const pass1 = `Velric!${Date.now().toString(36)}a`;
        const pass2 = `Velric!${Date.now().toString(36)}b`;
        const doReset = (pass: string) => get(resetUrl, { method: "POST", body: input.bodyTemplate.trim().startsWith("{") ? JSON.stringify({ token: input.token, password: pass }) : `token=${encodeURIComponent(input.token ?? "")}&password=${encodeURIComponent(pass)}`, headers: hdrs(), proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 128 * 1024 });
        const login = (pass: string) => get(input.loginUrl!.replaceAll("{EMAIL}", encodeURIComponent(input.email)).replaceAll("{PASS}", encodeURIComponent(pass)), { method: "POST", headers: hdrs(), proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 128 * 1024 });
        // "Succeeded" = the response is a real answer from the app: not a
        // redirect, not a wall, not a denial. For the login, a session/token
        // is the positive proof; a plain 200 is accepted only as "not bounced".
        const okResp = (r: FetchResult): boolean => judge({}, r).kind === "hit";
        const r1 = await doReset(pass1);
        const l1 = await login(pass1);
        const r2 = await doReset(pass2);
        const l2 = await login(pass2);
        const reusable = [r1, l1, r2, l2].every(okResp);
        probes.push({ name: "token-reuse", status: r2.status, verdict: reusable ? "reusable" : "safe", evidence: `reset1 ${r1.status}/login1 ${l1.status}; reset2 ${r2.status}/login2 ${l2.status}` });
      }
    }
  }
  const artifact = await writeJson(input.outputRoot, "reset_deep.json", { requestUrl: input.requestUrl, baseline: baseline.status, probes, tokenShape, refererHosts });
  return { baseline: baseline.status, probes, tokenShape, refererHosts, artifacts: [artifact] };
};
