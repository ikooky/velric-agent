import { differential, type Variant } from "../strategies/differential.js";
import { writeJson } from "../core/artifacts.js";
import { request, type FetchResult, type Identity } from "../core/http.js";
import { normalizeBody, charSimilarity } from "../core/text.js";

/** IDOR deep probe: beyond the numeric +1 prescreen — path-segment IDs,
 *  UUID/numeric swaps, POST body ID params, and response-content
 *  differentials (not just status). This file declares the id slots and
 *  variants, the three-reference oracle (owner / anonymous denial / variant),
 *  the identity-field evidence and the write-count self-proof; the owner
 *  baseline, per-variant admissibility (login page / redirect / WAF / denial-
 *  shaped 200 / SPA shell / transport error) and case records come from
 *  strategies/differential (core/verdict). */

export interface IdorDeepInput {
  /** endpoints merged.json-style: [{method, path, fields:[{name,in}]}] */
  readonly endpoints: { method: string; path: string; fields: { name: string; in: string }[] }[];
  readonly outputRoot: string;
  readonly baseUrl?: string;
  readonly cookie?: string;
  readonly headers?: Record<string, string>;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly maxTargets?: number;
  readonly applyBodyIdor?: boolean;
  /** Extra attacker-visible object IDs to try (from other roles' responses). */
  readonly objectIds?: readonly string[];
  /** write-IDOR mode: attempt modifying each discovered object instead of reading */
  readonly writeMode?: boolean;
  /** payload used for write-mode mutation (default: {"message":"IDOR-WRITE-PROBE"} spread into body) */
  readonly writePayload?: Record<string, unknown>;
  /** method for write-mode (default PATCH) */
  readonly writeMethod?: string;
}

export type IdorDeepVerdict = "idor-suspect" | "idor-confirmed" | "idor-confirmed-identity" | "idor-confirmed-write" | "public-or-unprotected" | "same-response" | "not-found" | "denied" | "skip";

export interface IdorDeepCandidate {
  readonly url: string;
  readonly method: string;
  readonly param: string;
  readonly location: "path" | "query" | "body";
  readonly original: string;
  readonly variant: string;
  readonly originalStatus: number;
  readonly variantStatus: number;
  /** content differential (sha256 prefix) — same status but different body = data leak */
  readonly contentDiff: boolean;
  readonly verdict: IdorDeepVerdict;
  /** Three-reference oracle detail (owner/attacker/denied): similarity to
   *  baseline and to the anonymous reference. */
  readonly oracle?: { simOwner: number; simDenied: number };
  /** Identity-field evidence: distinct owner-marker values across variant
   *  responses proves cross-principal data (email/username/phone). */
  readonly identityEvidence?: string;
}

export interface IdorDeepResult {
  readonly probed: number;
  readonly candidates: IdorDeepCandidate[];
  readonly artifacts: { path: string; bytes: number }[];
}

const ID_RE = /(?:^|[-_])(?:id|uid|user_?id|oid|cid|order_?id|rid|pid|fid|aid|tid|sid|no|num|number|uuid|guid)$/i;
const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

const variantsOf = (value: string, objectIds: readonly string[]): string[] => {
  const out: string[] = [];
  if (/^\d+$/.test(value)) {
    const n = Number(value);
    out.push(String(n + 1), String(Math.max(n - 1, 0)), "1");
  } else if (UUID_RE.test(value)) {
    out.push(value.slice(0, -1) + (value.slice(-1) === "a" ? "b" : "a"), "1");
  } else {
    out.push("1");
  }
  for (const oid of objectIds) if (oid && oid !== value) out.push(oid);
  return [...new Set(out)].slice(0, 6);
};

/** Encoded-ID variants (Auto-IDor ENCODINGS registry): when a slot value looks
 *  like base64/hex WRAPPING a meaningful id (eyJpZCI6MTB9 = {"id":10}), blind
 *  substitution of the encoded string can never hit a valid object — decode,
 *  swap the inner id, re-encode in the same shape. */

/** Identity-field extraction (pentest-ai sequential-identity confirmation):
 * pull owner-identifying values from a JSON/HTML response. */
const IDENTITY_KEYS = /(?:email|username|user_name|userName|phone|mobile|nickname|nick_name|full_?name)/i;
const extractIdentities = (body: string): Record<string, string> => {
  const out: Record<string, string> = {};
  try {
    const walk = (o: unknown): void => {
      if (o && typeof o === "object") {
        if (Array.isArray(o)) { for (const x of o) walk(x); return; }
        for (const [k, v] of Object.entries(o as Record<string, unknown>)) {
          if (IDENTITY_KEYS.test(k) && typeof v === "string" && v.length > 0) out[k] = v;
          walk(v);
        }
      }
    };
    walk(JSON.parse(body));
  } catch {
    // HTML fallback: input values / meta content
    for (const m of body.matchAll(/<input[^>]*name="(email|username|phone|nickname)"[^>]*value="([^"]*)"/gi)) {
      out[m[1]!.toLowerCase()] = m[2]!;
    }
  }
  return out;
};

const sub = (s: string, from: string, to: string): string => s.split(from).join(to);

interface IdTarget { kind: "path" | "query" | "body"; name: string; value: string }

/** Drop credential headers for the anonymous reference request. */
const stripCredentialHeaders = (headers?: Record<string, string>): Record<string, string> | undefined => {
  if (!headers) return undefined;
  const out: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    if (/^(cookie|authorization|proxy-authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token)$/i.test(k)) continue;
    out[k] = v;
  }
  return Object.keys(out).length > 0 ? out : undefined;
};

const fingerprint = (r: FetchResult): string => `${r.status}:${r.sha256?.slice(0, 16) ?? ""}`;

export const probeIdorDeep = async (input: IdorDeepInput): Promise<IdorDeepResult> => {
  const identity: Identity = { kind: "cookie", value: input.cookie };
  const wire = { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 8000 };
  const objectIds = input.objectIds ?? [];

  const targets = input.endpoints
    .map((e) => {
      const segIds: IdTarget[] = [...e.path.matchAll(/\/(\d{3,})(?=\/|$)/g)].map((m) => ({ kind: "path" as const, name: `segment:${m[1]}`, value: m[1]! }));
      const qIds: IdTarget[] = e.fields.filter((f) => f.in === "query" && ID_RE.test(f.name.replace(/\[\]$/, ""))).map((f) => ({ kind: "query" as const, name: f.name.replace(/\[\]$/, ""), value: "" }));
      const bIds: IdTarget[] = e.fields.filter((f) => f.in === "body" && ID_RE.test(f.name.replace(/\[\]$/, ""))).map((f) => ({ kind: "body" as const, name: f.name.replace(/\[\]$/, ""), value: "" }));
      return { e, ids: [...segIds, ...qIds, ...bIds] };
    })
    .filter((t) => t.ids.length > 0)
    .slice(0, input.maxTargets ?? 25);

  const candidates: IdorDeepCandidate[] = [];

  for (const { e, ids } of targets) {
    let url: URL;
    try {
      url = new URL(e.path.startsWith("http") ? e.path : `${input.baseUrl ?? ""}${e.path.startsWith("/") ? "" : "/"}${e.path}`);
    } catch { continue; }

    for (const id of ids.slice(0, 3)) {
      // Determine original value per location.
      let original: string;
      if (id.kind === "path") original = id.value;
      else if (id.kind === "query") original = url.searchParams.get(id.name) ?? "1";
      else original = "1";

      const method = e.method.toUpperCase();
      // State-change discipline: body-kind ID variants on mutating methods
      // re-fire POST/PUT/PATCH with attacker-chosen values — skip unless the
      // caller explicitly opted in (same gate as massAssign/replayTamper).
      if (id.kind === "body" && !["GET", "HEAD", "OPTIONS"].includes(method) && input.applyBodyIdor !== true && input.writeMode !== true) continue;
      const baseBody = id.kind === "body" ? JSON.stringify({ [id.name]: original }) : undefined;
      const spec = { url: url.toString(), method, body: baseBody, headers: input.headers, identity };
      const param = id.kind === "path" ? `segment:${original}` : id.name;
      const swap = (v: string): string => {
        if (id.kind === "path") return sub(spec.url, original, v);
        if (id.kind === "query") { const u2 = new URL(spec.url); u2.searchParams.set(id.name, v); return u2.toString(); }
        return spec.url;
      };
      const values = variantsOf(original, objectIds);

      if (input.writeMode === true) {
        // write-IDOR mode: attempt mutation instead of read; verify via the server's own
        // write counter (modified/updated/matched/n/ok > 0, or status:"success").
        const baseCall = await request(spec.url, { ...wire, ...spec });
        if (baseCall.status === 0 || baseCall.status >= 400) continue;
        for (const v of values) {
          const target = swap(v);
          const wBody = JSON.stringify({ ...(input.writePayload ?? { message: "IDOR-WRITE-PROBE" }), ...(id.kind === "body" ? { [id.name]: v } : {}) });
          const w = await request(target, { ...wire, method: input.writeMethod ?? "PATCH", body: wBody, headers: { "content-type": "application/json", ...(input.headers ?? {}) }, identity });
          let writeCount = 0;
          try { const wj = JSON.parse(w.body) as Record<string, unknown>; for (const k of ["modified", "updated", "matched", "n", "ok"]) { const n = Number(wj[k]); if (Number.isFinite(n)) { writeCount = Math.max(writeCount, n); } } if (typeof wj["status"] === "string" && wj["status"] === "success") writeCount = Math.max(writeCount, 1); } catch { /* non-JSON */ }
          const mutated = w.status >= 200 && w.status < 300 && writeCount > 0;
          candidates.push({ url: target, method: input.writeMethod ?? "PATCH", param, location: id.kind, original, variant: v, originalStatus: baseCall.status, variantStatus: w.status, contentDiff: mutated, verdict: mutated ? "idor-confirmed-write" : (w.status === 401 || w.status === 403 ? "denied" : w.status === 404 ? "not-found" : "same-response") });
        }
        continue;
      }

      // Baseline stability: fetch the SAME url twice — if the body hash moves
      // between two identical requests the endpoint embeds per-request noise
      // (timestamp/nonce/render id) and raw-hash differentials are worthless;
      // degrade to status-only verdicts for this endpoint. (Module rule; the
      // engine's single unchanged baseline cannot show this.)
      const baseCall = await request(spec.url, { ...wire, ...spec });
      if (baseCall.status === 0 || baseCall.status >= 400) continue;
      const baseCall2 = await request(spec.url, { ...wire, ...spec });
      const noisy = baseCall2.status === baseCall.status && fingerprint(baseCall2) !== fingerprint(baseCall);

      // Three-reference oracle (Auto-IDOR) needs the anonymous "correct denial"
      // reference for the SAME object the baseline owns.
      const deniedRef = await request(spec.url, { ...wire, ...spec, headers: stripCredentialHeaders(input.headers), identity: { kind: "cookie", value: undefined } });
      const deniedRefBody: string | null = deniedRef.status >= 200 && deniedRef.status < 300 ? deniedRef.body : null;

      const variants: Variant[] = values.map((v) => ({ name: v, mutate: () => ({ ...spec, url: swap(v), body: id.kind === "body" ? JSON.stringify({ [id.name]: v }) : baseBody }) }));

      const r = await differential(spec, variants, {
        outputRoot: input.outputRoot,
        artifactName: "idor_deep.json",
        ...wire,
        // The owner baseline is served as the reference for the hash and similarity rules but is
        // NOT an "unchanged" reference for judge: identical content IS the module's own
        // `same-response` verdict and the row has to exist.
        baseline: { unchanged: false },
        // Module oracle on top of core/verdict, on EVERY response so each variant carries a full
        // row (a login page / redirect / WAF / shell is `skip`, never a missing row); similarity and
        // identity evidence are computed on the FULL body and handed back as the finished record.
        oracleOnAny: true,
        oracle: ({ response, baseline, variant, verdict }) => {
          const v = variant.name;
          const record = (verdict: IdorDeepVerdict, contentDiff = false, extra: Partial<Pick<IdorDeepCandidate, "oracle" | "identityEvidence">> = {}): IdorDeepCandidate =>
            ({ url: swap(v), method: e.method, param, location: id.kind, original, variant: v, originalStatus: baseline?.status ?? baseCall.status, variantStatus: response.status, contentDiff, verdict, ...extra });
          // Identical fingerprint (status-only when the endpoint is noisy) = nothing changed.
          const same = noisy ? response.status === baseCall.status : fingerprint(response) === fingerprint(baseCall);
          if (same) return { hit: false, note: "same-response", data: record("same-response") };
          if (verdict.kind === "miss") {
            // Generic non-evidence shape. judge's own `denied` (a genuine 401/403) and a denial
            // served in a 200 envelope (gateway "200 + JSON error") keep the `denied` name, as does
            // a 404; a WAF block page (even when served as 403), a login page, a redirect, a shell
            // or a transport error is `skip` — the row stays, the finding does not.
            const named = verdict.reason === "denied" || verdict.reason === "deniedish-200" ? "denied" : response.status === 404 ? "not-found" : undefined;
            return { hit: false, note: verdict.reason, data: record(named ?? "skip") };
          }
          // 2xx with DIFFERENT content than the caller's own object = data of another principal.
          // Three-reference oracle (Auto-IDOR): confirmed ⟺ attacker ≈ owner
          // AND attacker ≉ denied(anon). attacker ≈ denied → public endpoint,
          // not IDOR. Owner baseline failed → inconclusive, stay suspect.
          const nVar = normalizeBody(response.body);
          const nOwn = normalizeBody(baseCall.body);
          const simOwner = charSimilarity(nVar, nOwn);
          const simDenied = deniedRefBody === null ? 0 : charSimilarity(nVar, normalizeBody(deniedRefBody));
          const idsVar = extractIdentities(response.body);
          const idsOwn = extractIdentities(baseCall.body);
          const distinctIdentity = Object.keys(idsVar).filter((k) => idsOwn[k] !== undefined && idsVar[k] !== idsOwn[k]);
          const oracle = { simOwner, simDenied };
          if (simDenied > 0.9) return { hit: false, note: "public-or-unprotected", data: record("public-or-unprotected", false, { oracle }) };
          const identityEvidence = distinctIdentity.map((k) => `${k}: ${idsOwn[k]} → ${idsVar[k]}`).join("; ");
          if (simOwner >= 0.85 && distinctIdentity.length > 0) return { hit: true, note: `identity ${identityEvidence}`, data: record("idor-confirmed-identity", true, { oracle, identityEvidence }) };
          if (simOwner >= 0.85) return { hit: true, note: `sim=${simOwner.toFixed(3)}`, data: record("idor-confirmed", true, { oracle }) };
          return { hit: true, note: `sim=${simOwner.toFixed(3)}`, data: record("idor-suspect", true, { oracle }) };
        },
      });

      candidates.push(...r.cases.map((c) => c.data as IdorDeepCandidate));
    }
  }

  // The engine's per-case document is replaced by the module's frozen document (same file name).
  const artifact = await writeJson(input.outputRoot, "idor_deep.json", { probed: targets.length, candidates });
  return { probed: targets.length, candidates, artifacts: [artifact] };
};
