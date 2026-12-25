import { request, type FetchResult } from "../core/http.js";
import { writeJson } from "../core/artifacts.js";
import { judge } from "../core/verdict.js";

/** OAuth / OIDC authorization-request tampering: redirect_uri parsing quirks
 *  that silently land the code at an attacker host (open redirect → account
 *  takeover when the flow auto-redirects), plus PKCE downgrade and missing
 *  state. Accepted = IdP itself 30x's to the evil URI without a consent step;
 *  a 200 that merely embeds the URI is reported weaker (needs one click).
 *  The redirect_uri matrix (Location host, code/token in the URL) is this
 *  module's own; core/verdict answers only the generic question of whether
 *  a 200 is a real consent/error page or the IdP's login wall — a wall that
 *  echoes the redirect_uri is not a one-click landing. */

export interface OAuthInput {
  /** Authorization endpoint including static params; {REDIRECT} and {STATE} are substituted. */
  readonly authzUrl: string;
  /** The legitimate registered redirect (e.g. https://app.example.com/callback). */
  readonly redirect: string;
  readonly outputRoot: string;
  readonly cookie?: string;
  readonly headers?: Record<string, string>;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  /** Extra checks: PKCE downgrade + empty state (default true). */
  readonly pkce?: boolean;
}

export type OAuthVerdict = "accepted" | "consent-page" | "rejected" | "error";

export interface OAuthVector {
  readonly name: string;
  readonly redirectUri: string;
  readonly status: number;
  readonly locationHost: string;
  readonly verdict: OAuthVerdict;
  readonly evidence: string;
}

export interface OAuthAux {
  readonly name: string;
  readonly status: number;
  readonly locationHost: string;
  readonly note: string;
}

export interface OAuthResult {
  readonly honest: { redirect: string; host: string };
  readonly vectors: OAuthVector[];
  readonly aux: OAuthAux[];
  readonly takeoverRisk: boolean;
  readonly artifacts: { path: string; bytes: number }[];
}

const EVIL = "evil-velric.test";

const buildVectors = (legit: URL): { name: string; uri: string }[] => {
  const host = legit.host;
  const base = `${legit.protocol}//${host}`;
  const pathAndQuery = `${legit.pathname}${legit.search}`;
  return [
    { name: "subdomain-suffix", uri: `${base}.${EVIL}${pathAndQuery}` },
    { name: "userinfo-at", uri: `${legit.protocol}//${host}@${EVIL}${pathAndQuery}` },
    { name: "evil-prefix-path", uri: `https://${EVIL}${pathAndQuery}` },
    { name: "query-embed", uri: `https://${EVIL}/?next=${encodeURIComponent(legit.href)}` },
    { name: "fragment-at", uri: `https://${EVIL}/#@${host}${pathAndQuery}` },
    { name: "dot-segment", uri: `${base}/../${EVIL}${pathAndQuery}` },
    { name: "protocol-relative", uri: `//${EVIL}${pathAndQuery}` },
    { name: "scheme-downgrade", uri: `http://${host}${pathAndQuery}` },
    { name: "path-append", uri: `${legit.href}/${EVIL}` },
    { name: "encoded-slash", uri: `${legit.protocol}//${EVIL}%2f%2e%2e${pathAndQuery}` },
    { name: "javascript", uri: `javascript:alert(document.domain)` },
  ];
};

const locHost = (loc: string | undefined): string => {
  if (!loc) return "";
  try { return new URL(loc, "https://base.invalid").host; } catch { return loc.slice(0, 40); }
};

const submit = async (input: OAuthInput, redirectUri: string, extraParams: string): Promise<FetchResult> => {
  const url = input.authzUrl
    .replaceAll("{REDIRECT}", encodeURIComponent(redirectUri))
    .replaceAll("{STATE}", "velric")
    .replaceAll("{EXTRA}", extraParams);
  const headers: Record<string, string> = { ...(input.headers ?? {}) };
  if (input.cookie) headers.cookie = input.cookie;
  return request(url, { headers, proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 256 * 1024 });
};

export const probeOAuthBypass = async (input: OAuthInput): Promise<OAuthResult> => {
  const legit = new URL(input.redirect);
  // Baseline: the honest redirect must be accepted before quirks mean anything.
  const honest = await submit(input, input.redirect, "");
  const honestLoc = honest.headers.location ?? "";
  const honestHost = locHost(honestLoc) || legit.host;
  const legitOk = honest.status >= 300 && honest.status < 400 && honestHost === legit.host;

  const vectors: OAuthVector[] = [];
  for (const v of buildVectors(legit)) {
    let r: FetchResult;
    try { r = await submit(input, v.uri, ""); } catch (e) {
      vectors.push({ name: v.name, redirectUri: v.uri, status: 0, locationHost: "", verdict: "error", evidence: (e as Error).message.slice(0, 100) });
      continue;
    }
    const loc = r.headers.location ?? "";
    const target = locHost(loc);
    const redirectsToEvil = target.includes(EVIL);
    const bodyMentionsEvil = r.body.includes(EVIL);
    let verdict: OAuthVerdict;
    let evidence: string;
    if (r.status >= 300 && r.status < 400 && redirectsToEvil) { verdict = "accepted"; evidence = `302 → ${loc.slice(0, 120)}`; }
    else if (r.status >= 200 && r.status < 300) {
      // The one generic question: is this 200 a real consent/error page, or the
      // IdP's login wall (which echoes the redirect_uri for information only)?
      const j = judge({}, r);
      if (j.kind === "miss" && (j.reason === "login-page" || j.reason === "shell-page" || j.reason === "deniedish-200")) { verdict = "rejected"; evidence = `status ${r.status}, URI echoed on the login wall — not a consent page (${j.reason})`; }
      else if (bodyMentionsEvil) { verdict = "consent-page"; evidence = "URI echoed in consent/error page — one click to land"; }
      else { verdict = "rejected"; evidence = `status ${r.status}, URI not echoed`; }
    }
    else if (r.status === 0 || r.status >= 500) { verdict = "error"; evidence = `status ${r.status}`; }
    else if (r.status >= 300 && r.status < 400) { verdict = "rejected"; evidence = `→ ${loc.slice(0, 100) || "no location"}`; }
    else {
      // 4xx: name a WAF block when it is one — an edge block is not a verdict on the redirect_uri.
      const waf = judge({}, r);
      verdict = "rejected";
      evidence = waf.kind === "miss" && waf.reason === "waf-blocked" ? `status ${r.status}, ${waf.waf ?? "waf"} block page in front of the IdP` : `status ${r.status}, URI not echoed`;
    }
    vectors.push({ name: v.name, redirectUri: v.uri, status: r.status, locationHost: target || "-", verdict, evidence });
  }

  const aux: OAuthAux[] = [];
  if (input.pkce !== false) {
    const plain = await submit(input, input.redirect, "&code_challenge=velricchallenge12345678901234567890123&code_challenge_method=plain");
    aux.push({ name: "pkce-plain", status: plain.status, locationHost: locHost(plain.headers.location), note: plain.status < 400 ? "plain method accepted (S256 downgrade surface)" : "plain rejected" });
    const missing = await submit(input, input.redirect, "&code_challenge_method=S256");
    aux.push({ name: "pkce-no-challenge", status: missing.status, locationHost: locHost(missing.headers.location), note: missing.status < 400 ? "method without challenge tolerated" : "challenge required" });
    const noState = await submit(input, input.redirect, "");
    aux.push({ name: "empty-state", status: noState.status, locationHost: locHost(noState.headers.location), note: noState.status < 400 ? "empty state accepted → login-CSRF surface" : "state required" });
  }

  const autoAccepted = vectors.filter((v) => v.verdict === "accepted");
  const takeoverRisk = legitOk && autoAccepted.length > 0;
  const artifact = await writeJson(input.outputRoot, "oauth_bypass.json", { authzUrl: input.authzUrl, honest: { redirect: input.redirect, host: honestHost, accepted: legitOk }, vectors, aux, takeoverRisk });
  return { honest: { redirect: input.redirect, host: honestHost }, vectors, aux, takeoverRisk, artifacts: [artifact] };
};
