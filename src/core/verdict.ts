import type { FetchResult } from "./http.js";
import { normalizeBody, charSimilarity } from "./text.js";

/** The minimum a judgment needs from a response. FetchResult satisfies it. */
export type Response = Pick<FetchResult, "status" | "body" | "bytes" | "contentType" | "headers" | "finalUrl" | "complete" | "truncated"> & { readonly url?: string };

/** Reference responses a candidate is compared against. Any may be absent. */
export interface Baseline {
  /** The protected/gated response (401/403/denied page) when the target is known to be gated. */
  readonly denied?: Response;
  /** A random nonexistent path's response — the soft-404 shape. */
  readonly soft?: Response;
  /** The same request without the mutation (differential commands). */
  readonly unchanged?: Response;
}

export type MissReason =
  | "soft-404" | "login-redirect" | "login-page" | "deniedish-200" | "shell-page"
  | "same-as-baseline" | "waf-blocked" | "denied" | "redirect" | "error" | "ambiguous";

export type Verdict =
  | { readonly kind: "hit"; readonly confidence: "confirmed" | "probable"; readonly evidence: string }
  | { readonly kind: "miss"; readonly reason: MissReason; readonly evidence: string; readonly waf?: string };

export interface JudgeOptions {
  /** Path that was requested — lets a followed redirect be detected as "landed elsewhere". */
  readonly requestedPath?: string;
  /** Similarity to the soft-404 page above which a candidate is treated as the same page. */
  readonly softThreshold?: number;
  /** Similarity to the denial page above which a 2xx is only "probable". */
  readonly deniedThreshold?: number;
  /** A candidate matching soft-404 is still a hit when it is this many times larger. */
  readonly softSizeFactor?: number;
  readonly loginMarkers?: RegExp;
}

/** Login / auth-wall content markers (page-level, no redirect). The login words must start a
 *  word: "/usr/sbin/nologin" in a passwd file is a shell path, not a login wall. */
export const LOGIN_MARKERS = /(?<![a-z])(?:sign[\s-]?in|log[\s-]?in|login)|unauthori[sz]ed|forbidden|access[- ]?denied|password required|please (?:login|authenticate)/i;

/** WAF block signatures: (server header, body marker). Either may be absent. */
export const WAF_SIGNATURES: readonly { readonly name: string; readonly header: RegExp; readonly body?: RegExp }[] = [
  { name: "cloudflare", header: /cloudflare/i, body: /attention required|cf-ray|cloudflare|just a moment/i },
  { name: "aws-waf", header: /awswaf|x-amzn-requestid/i, body: /request blocked|aws waf|x-amzn-waf-action/i },
  { name: "akamai", header: /akamai/i, body: /access denied|akamai|reference #/i },
  { name: "imperva", header: /imperva|incapsula/i, body: /incapsula|imperva|request unsuccessful/i },
  { name: "f5-bigip", header: /bigip|f5/i, body: /the requested url was rejected|bigip/i },
  { name: "sucuri", header: /sucuri/i, body: /sucuri/i },
  { name: "modsecurity", header: /mod_security/i, body: /mod_security|not acceptable/i },
  { name: "generic-block", header: /.*/, body: /request blocked|security rule (?:violation|id)|web application firewall|firewall has (?:blocked|detected)|forbidden request|blocked by/i },
];

const headerText = (h: Readonly<Record<string, string>>): string => Object.entries(h).map(([k, v]) => `${k}: ${v}`).join("\n");

/** Identify a WAF block page from status + headers + body. Returns the WAF name when it is one. */
export const wafBlock = (r: Response): string | undefined => {
  if (![400, 403, 406, 429, 501, 503].includes(r.status)) return undefined;
  const hs = headerText(r.headers ?? {});
  const body = r.body.slice(0, 2048);
  for (const w of WAF_SIGNATURES) if (w.header.test(hs) && (!w.body || w.body.test(body))) return w.name;
  return undefined;
};

const is2xx = (s: number): boolean => s >= 200 && s < 300;
const is3xx = (s: number): boolean => s >= 300 && s < 400;

/** SPA index / empty shell: tiny or markup-skeleton HTML that a client-side
 *  router serves for every path. Never evidence a route was reached. */
const shellSuspect = (r: Response): boolean => {
  if (!is2xx(r.status)) return false;
  if (r.contentType.includes("json") || r.contentType.includes("javascript")) return false;
  // Content type decides: an explicit non-HTML type (octet-stream, zip, text/x-php,
  // image/svg+xml …) is a FILE, not a page — "<?php" / "<xml" must not trip the shell
  // rule. The leading-"<" sniff only applies when the type is absent/generic.
  const ct = r.contentType.split(";")[0]!.trim().toLowerCase();
  if (ct && !["text/html", "application/xhtml+xml"].includes(ct)) return false;
  const html = ct === "text/html" || ct === "application/xhtml+xml" || r.body.trimStart().startsWith("<");
  if (!html) return false;
  // SPA index / skeleton: markup with almost no visible text (client-side router answers 200 for everything).
  if (r.body.replace(/<script[\s\S]*?<\/script>/gi, "").replace(/<[^>]+>/g, "").replace(/\s+/g, " ").trim().length < 200) return true;
  // Listing shell: a <table> is present but holds no data rows — page chrome without the data.
  if (/<table/i.test(r.body) && (r.body.match(/<td/g) ?? []).length <= 2 && r.body.length > 3000) return true;
  return false;
};

const landedOnLogin = (r: Response, o: JudgeOptions): boolean => {
  const loc = r.headers?.location ?? "";
  if (is3xx(r.status) && loc) {
    if (LOGIN_MARKERS.test(loc)) return true;
    if (o.requestedPath) { try { if (new URL(loc, r.url ?? "http://x").pathname.replace(/\/$/, "") !== o.requestedPath.replace(/\/$/, "")) return true; } catch { return true; } }
    return false;
  }
  // A followed redirect: finalUrl differs from the URL that was actually requested.
  if (r.finalUrl && o.requestedPath && r.url !== undefined && r.finalUrl !== r.url) {
    try { if (new URL(r.finalUrl).pathname.replace(/\/$/, "") !== o.requestedPath.replace(/\/$/, "")) return true; } catch { /* ignore */ }
  }
  return false;
};

const DENIEDISH = /access[- ]?denied|forbidden|unauthori[sz]ed|permission denied|not authorised|insufficient (?:permissions|privileges)/i;

/**
 * Decide whether a candidate response is evidence of access (hit) or one of
 * the known non-evidence shapes (miss). Every rule here was learned on a real
 * target and is applied to EVERY command — no module keeps a private copy.
 */
export const judge = (b: Baseline, r: Response, o: JudgeOptions = {}): Verdict => {
  const softT = o.softThreshold ?? 0.98;
  const deniedT = o.deniedThreshold ?? 0.9;
  const sizeF = o.softSizeFactor ?? 1.5;
  const markers = o.loginMarkers ?? LOGIN_MARKERS;
  const head = r.body.slice(0, 4000);

  if (r.status === 0 || r.complete === false || r.truncated === true) return { kind: "miss", reason: "error", evidence: `status ${r.status}${r.truncated ? ", body truncated" : ""}` };
  const waf = wafBlock(r);
  if (waf) return { kind: "miss", reason: "waf-blocked", evidence: `status ${r.status}, ${waf} block page`, waf };
  if (is3xx(r.status) || landedOnLogin(r, o)) {
    if (landedOnLogin(r, o)) return { kind: "miss", reason: "login-redirect", evidence: `${r.status} → ${r.headers?.location ?? r.finalUrl ?? "?"}` };
    return { kind: "miss", reason: "redirect", evidence: `${r.status} → ${r.headers?.location ?? "?"}` };
  }
  if (r.status === 401 || r.status === 403) return { kind: "miss", reason: "denied", evidence: `status ${r.status}` };
  if (r.status >= 400) return { kind: "miss", reason: "error", evidence: `status ${r.status}` };

  // 2xx from here — content decides. Order matters: the most specific cause wins.
  // soft-404 first (a calibrated "not found" page explains the 200 better than any generic shape rule).
  if (b.soft && b.soft.bytes > 0 && charSimilarity(normalizeBody(r.body), normalizeBody(b.soft.body)) >= softT) {
    if (!(r.bytes > b.soft.bytes * sizeF && !markers.test(head))) return { kind: "miss", reason: "soft-404", evidence: `matches soft-404 shape (${r.bytes}B vs ${b.soft.bytes}B)` };
  }
  if (markers.test(head) && !DENIEDISH.test(head)) return { kind: "miss", reason: "login-page", evidence: `200 with login-page content` };
  // A 2xx whose body is a denial message is a gateway's "200 + JSON error" shape — content, not status, decides.
  // Only short bodies qualify: a long page that merely mentions "forbidden" somewhere is not a denial.
  if (DENIEDISH.test(head) && r.bytes < 4096) return { kind: "miss", reason: "deniedish-200", evidence: `200 with denial text (${r.bytes}B)` };

  const norm = normalizeBody(r.body);
  // Differential context first: identical to the UNCHANGED (2xx) baseline means "nothing changed" —
  // decided before any shape rule, because when the baseline itself is a shell (SPA), every path
  // answers the same shell and "same-as-baseline" is the truthful reason, not "shell-page".
  if (b.unchanged && b.unchanged.body && is2xx(b.unchanged.status)) {
    if (charSimilarity(norm, normalizeBody(b.unchanged.body)) >= 0.999) return { kind: "miss", reason: "same-as-baseline", evidence: `identical to unchanged baseline` };
  }
  // Shell page is a non-evidence shape ONLY when it differs from the unchanged baseline — i.e. the
  // command is probing other paths (discovery) and this path answered with the SPA skeleton.
  if (shellSuspect(r)) return { kind: "miss", reason: "shell-page", evidence: `200 shell page (${r.bytes}B)` };
  if (b.denied && b.denied.body) {
    const simDenied = charSimilarity(norm, normalizeBody(b.denied.body));
    if (!is2xx(b.denied.status) && r.status === b.denied.status && simDenied >= 0.98) return { kind: "miss", reason: "same-as-baseline", evidence: `same as baseline (${r.status})` };
    if (simDenied >= deniedT) return { kind: "miss", reason: "ambiguous", evidence: `2xx but ${(simDenied * 100).toFixed(0)}% similar to denial page` };
    const conf: "confirmed" | "probable" = simDenied < 0.5 ? "confirmed" : "probable";
    return { kind: "hit", confidence: conf, evidence: `${r.status}, ${r.bytes}B, ${conf} (sim-to-denied ${simDenied.toFixed(2)})` };
  }
  return { kind: "hit", confidence: "confirmed", evidence: `${r.status}, ${r.bytes}B` };
};

export type AuthSemantic = "auth-ok" | "bad-cred" | "rate-limited" | "locked" | "captcha" | "error" | "unknown";

/** Semantic class of an auth-endpoint response (login/OTP/register). */
export const classifyResponse = (r: Response, ctx: { readonly kind: "login" | "otp" | "register" }): AuthSemantic => {
  const s = r.status; const body = r.body.slice(0, 4000);
  if (s === 0) return "error";
  if (s === 429 || /too many (?:attempts|requests)|rate limit/i.test(body)) return "rate-limited";
  if (/account (?:is )?locked|locked due to|too many failed/i.test(body)) return "locked";
  if (/captcha|recaptcha|hcaptcha|turnstile|verify you are human/i.test(body)) return "captcha";
  if (s >= 500) return "error";
  if (s >= 200 && s < 300) {
    if (/"(?:token|accessToken|access_token|sessionToken|jwt|sessionId)"\s*:\s*"[^"]{8,}"/i.test(body) || /set-cookie/.test(Object.keys(r.headers ?? {}).join(",")) && /session|sid|token/i.test(r.headers?.["set-cookie"] ?? "")) return "auth-ok";
    if (ctx.kind === "login" && /invalid (?:username|password|credentials)|incorrect (?:password|login)|wrong (?:password|credentials)|no such user|user not found|not found/i.test(body)) return "bad-cred";
    if (ctx.kind === "register" && /already (?:exists|registered|taken)|in use/i.test(body)) return "bad-cred";
    return "unknown";
  }
  if (s === 401 || s === 403 || [400, 404, 406, 409, 422].includes(s)) return ctx.kind === "register" && s === 400 ? "unknown" : "bad-cred";
  return "unknown";
};
