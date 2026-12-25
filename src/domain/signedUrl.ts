import { softBaseline } from "../core/baseline.js";
import { writeJson } from "../core/artifacts.js";
import { request } from "../core/http.js";
import { judge } from "../core/verdict.js";

/** Signed-URL enforcement: does the storage backend really verify the
 *  signature, or only the presence of a token? Strips signature, strips
 *  expiry, rewrites expiry, case-mangles the key, walks `..` across keys and
 *  re-orders the query. A 200 with real content (not an XML error, not a
 *  login page / SPA shell / soft-404 fallback) on a stripped variant is an
 *  open bucket through a signed door. */

export interface SignedUrlInput {
  readonly url: string;
  readonly outputRoot: string;
  readonly proxy?: string;
  readonly timeoutMs?: number;
}

export type SignedVerdict = "unchecked" | "signature-ignored" | "expiry-ignored" | "intact" | "blocked";

export interface SignedCase {
  readonly name: string;
  readonly status: number;
  readonly bytes: number;
  readonly verdict: SignedVerdict;
  readonly evidence: string;
}

export interface SignedUrlResult {
  /** Whether the input actually carried signature/expiry params. */
  readonly signed: boolean;
  readonly cases: SignedCase[];
  readonly exploitable: boolean;
  readonly artifacts: { path: string; bytes: number }[];
}

const SIG_KEYS = ["X-Amz-Signature", "X-Amz-Credential", "X-Amz-Date", "sig", "Signature", "se", "sp", "sv", "sr"];
const EXPIRY_KEYS = ["X-Amz-Expires", "Expires", "se"];
/** Storage-backend refusal bodies (module-specific: these are the XML/JSON error codes S3/Azure/GCS answer with). */
const ERROR_BODY = /(SignatureDoesNotMatch|AuthenticationFailed|ExpiredToken|AccessDenied|AuthorizationFailure|Request has expired|signature mismatch)/i;

const rebuild = (u: URL, mutate: (q: URLSearchParams) => void): string => {
  const c = new URL(u.href);
  mutate(c.searchParams);
  return c.href;
};

export const probeSignedUrl = async (input: SignedUrlInput): Promise<SignedUrlResult> => {
  const u = new URL(input.url);
  const signed = [...u.searchParams.keys()].some((k) => SIG_KEYS.includes(k) || EXPIRY_KEYS.includes(k));
  const cases: SignedCase[] = [];
  const get = (url: string) => request(url, { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 512 * 1024 });
  const requestedPath = u.pathname;

  const base = await get(u.href);
  cases.push({ name: "baseline", status: base.status, bytes: base.bytes, verdict: "intact", evidence: `original ${base.status}, ${base.bytes}B` });
  // Soft-404 shape of this origin: a 200 that is really the frontend's "not found" page is not an open object.
  const soft = await softBaseline(u.href, { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000 });

  const variants: { name: string; url: string; kind: "sig" | "exp" | "other" }[] = [
    { name: "signature-stripped", url: rebuild(u, (q) => { for (const k of SIG_KEYS) q.delete(k); }), kind: "sig" },
    { name: "expiry-stripped", url: rebuild(u, (q) => { for (const k of EXPIRY_KEYS) q.delete(k); }), kind: "exp" },
    { name: "signature+expiry-stripped", url: rebuild(u, (q) => { for (const k of [...SIG_KEYS, ...EXPIRY_KEYS]) q.delete(k); }), kind: "sig" },
    { name: "expiry-extended", url: rebuild(u, (q) => { for (const k of EXPIRY_KEYS) if (q.has(k)) q.set(k, "604800"); }), kind: "exp" },
    { name: "signature-garbage", url: rebuild(u, (q) => { if (q.has("X-Amz-Signature")) q.set("X-Amz-Signature", "0".repeat(64)); else if (q.has("sig")) q.set("sig", "AAAA"); }), kind: "sig" },
    { name: "path-case-changed", url: (() => { const c = new URL(u.href); c.pathname = c.pathname.replace(/[^/]+$/, (s) => s.toUpperCase()); return c.href; })(), kind: "other" },
    { name: "path-dot-segment", url: (() => { const c = new URL(u.href); c.pathname = c.pathname.replace(/\/[^/]+$/, (s) => `${s}/..${s}`); return c.href; })(), kind: "other" },
    { name: "query-reordered", url: (() => { const c = new URL(u.href); const entries = [...c.searchParams.entries()].reverse(); c.search = ""; for (const [k, v] of entries) c.searchParams.append(k, v); return c.href; })(), kind: "other" },
  ];

  for (const v of variants) {
    const r = await get(v.url);
    // Module-specific first: a storage-backend error body is a refusal even on 200 (some gateways wrap the XML in a 200).
    const errorMatch = ERROR_BODY.exec(r.body);
    if (errorMatch) { cases.push({ name: v.name, status: r.status, bytes: r.bytes, verdict: "blocked", evidence: `${r.status}, ${r.bytes}B (${errorMatch[0]})` }); continue; }
    // Then core/verdict: login pages, SPA shells, soft-404 fallbacks, redirects and denials are not "served".
    const j = judge({ soft }, { ...r, url: v.url }, { requestedPath });
    if (j.kind === "hit") {
      const verdict: SignedVerdict = v.kind === "sig" ? "signature-ignored" : v.kind === "exp" ? "expiry-ignored" : "intact";
      cases.push({ name: v.name, status: r.status, bytes: r.bytes, verdict, evidence: `${r.status}, ${r.bytes}B served without valid ${v.kind === "sig" ? "signature" : v.kind === "exp" ? "expiry" : "identifier"}${j.confidence === "confirmed" ? "" : ` (${j.evidence})`}` });
    } else {
      cases.push({ name: v.name, status: r.status, bytes: r.bytes, verdict: "blocked", evidence: j.evidence });
    }
  }

  const exploitable = cases.some((c) => c.verdict === "signature-ignored" || c.verdict === "expiry-ignored");
  const artifact = await writeJson(input.outputRoot, "signed_url.json", { url: input.url, signed, cases, exploitable });
  return { signed, cases, exploitable, artifacts: [artifact] };
};
