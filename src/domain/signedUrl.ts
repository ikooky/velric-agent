import { differential, collectBaseline, type Variant } from "../strategies/differential.js";
import { writeJson } from "../core/artifacts.js";
import type { Verdict } from "../core/verdict.js";

/** Signed-URL enforcement: does the storage backend really verify the
 *  signature, or only the presence of a token? Strips signature, strips
 *  expiry, rewrites expiry, case-mangles the key, walks `..` across keys and
 *  re-orders the query. A 200 with real content (not an XML error, not a
 *  login page / SPA shell / soft-404 fallback) on a stripped variant is an
 *  open bucket through a signed door. This file declares the signature
 *  manipulations and the storage-error oracle; the baseline (the signed URL
 *  itself, served as a reference that must NOT make an identical variant read
 *  as "unchanged" — the same content IS the finding), the origin's soft-404
 *  shape, the variant loop, admissibility and case records come from
 *  strategies/differential. */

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

type Kind = "sig" | "exp" | "other";
const MANIPULATIONS: { name: string; kind: Kind; rewrite: (u: URL) => string }[] = [
  { name: "signature-stripped", kind: "sig", rewrite: (u) => rebuild(u, (q) => { for (const k of SIG_KEYS) q.delete(k); }) },
  { name: "expiry-stripped", kind: "exp", rewrite: (u) => rebuild(u, (q) => { for (const k of EXPIRY_KEYS) q.delete(k); }) },
  { name: "signature+expiry-stripped", kind: "sig", rewrite: (u) => rebuild(u, (q) => { for (const k of [...SIG_KEYS, ...EXPIRY_KEYS]) q.delete(k); }) },
  { name: "expiry-extended", kind: "exp", rewrite: (u) => rebuild(u, (q) => { for (const k of EXPIRY_KEYS) if (q.has(k)) q.set(k, "604800"); }) },
  { name: "signature-garbage", kind: "sig", rewrite: (u) => rebuild(u, (q) => { if (q.has("X-Amz-Signature")) q.set("X-Amz-Signature", "0".repeat(64)); else if (q.has("sig")) q.set("sig", "AAAA"); }) },
  { name: "path-case-changed", kind: "other", rewrite: (u) => { const c = new URL(u.href); c.pathname = c.pathname.replace(/[^/]+$/, (s) => s.toUpperCase()); return c.href; } },
  { name: "path-dot-segment", kind: "other", rewrite: (u) => { const c = new URL(u.href); c.pathname = c.pathname.replace(/\/[^/]+$/, (s) => `${s}/..${s}`); return c.href; } },
  { name: "query-reordered", kind: "other", rewrite: (u) => { const c = new URL(u.href); const entries = [...c.searchParams.entries()].reverse(); c.search = ""; for (const [k, v] of entries) c.searchParams.append(k, v); return c.href; } },
];

/** Engine verdict → the frozen enum. A hit on a stripped/rewritten signature or expiry is that
 *  enforcement being ignored; a hit on a path/query re-spelling is an intact serve; anything
 *  core/verdict named (login page, SPA shell, soft-404 fallback, redirect, denial, WAF) is blocked. */
const toCase = (m: (typeof MANIPULATIONS)[number], c: { status: number; bytes: number; verdict: Verdict; note?: string }): SignedCase => {
  if (c.note !== undefined) return { name: m.name, status: c.status, bytes: c.bytes, verdict: "blocked", evidence: c.note };
  const j = c.verdict;
  if (j.kind === "hit") {
    const verdict: SignedVerdict = m.kind === "sig" ? "signature-ignored" : m.kind === "exp" ? "expiry-ignored" : "intact";
    const what = m.kind === "sig" ? "signature" : m.kind === "exp" ? "expiry" : "identifier";
    return { name: m.name, status: c.status, bytes: c.bytes, verdict, evidence: `${c.status}, ${c.bytes}B served without valid ${what}${j.confidence === "confirmed" ? "" : ` (${j.evidence})`}` };
  }
  return { name: m.name, status: c.status, bytes: c.bytes, verdict: "blocked", evidence: j.evidence };
};

export const probeSignedUrl = async (input: SignedUrlInput): Promise<SignedUrlResult> => {
  const u = new URL(input.url);
  const signed = [...u.searchParams.keys()].some((k) => SIG_KEYS.includes(k) || EXPIRY_KEYS.includes(k));
  const engine = { outputRoot: input.outputRoot, artifactName: "signed_url.json", proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 512 * 1024 };
  // The signed request is NOT an "unchanged" reference for judge: a variant answering the SAME
  // content is exactly the finding (the signature was ignored). It is still the baseline ROW, so it
  // is served once here, before the variants, as before.
  const baseline = { unchanged: false as const, soft: true as const };
  const variants: Variant[] = MANIPULATIONS.map((m) => ({ name: m.name, mutate: () => ({ url: m.rewrite(u) }) }));

  const base = await collectBaseline({ url: u.href }, { ...engine, baseline: { unchanged: true, soft: false } });
  const r = await differential({ url: u.href }, variants, {
    ...engine,
    baseline,
    // Storage-error bodies refuse even on 200 (some gateways wrap the XML in a 200) and on 403/5xx
    // that judge never admits — the oracle must see every response.
    oracleOnAny: true,
    oracle: ({ response }) => {
      const errorMatch = ERROR_BODY.exec(response.body);
      return errorMatch ? { hit: false, note: `${response.status}, ${response.bytes}B (${errorMatch[0]})` } : false;
    },
  });

  const baselineRow: SignedCase = base.unchanged
    ? { name: "baseline", status: base.unchanged.status, bytes: base.unchanged.bytes, verdict: "intact", evidence: `original ${base.unchanged.status}, ${base.unchanged.bytes}B` }
    : { name: "baseline", status: 0, bytes: 0, verdict: "intact", evidence: "original unreachable" };
  const cases: SignedCase[] = [baselineRow, ...r.cases.map((c) => toCase(MANIPULATIONS.find((x) => x.name === c.variant)!, c))];

  const exploitable = cases.some((c) => c.verdict === "signature-ignored" || c.verdict === "expiry-ignored");
  // The engine's per-case record is replaced by the module's document (same file name).
  const artifact = await writeJson(input.outputRoot, "signed_url.json", { url: input.url, signed, cases, exploitable });
  return { signed, cases, exploitable, artifacts: [artifact] };
};
