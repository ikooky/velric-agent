import { writeJson } from "../core/artifacts.js";
import { request, type FetchResult } from "../core/http.js";
import { judge } from "../core/verdict.js";
import { mkdir, readFile } from "node:fs/promises";
import { normalizeBody, tokenSimilarity } from "../core/text.js";
import { join } from "node:path";
import { createHash } from "node:crypto";

/** Authorization enforcement replay: takes a traffic recording
 *  (traffic.ndjson + blobs/ from traffic_record — the high-priv user's real
 *  browsing), re-fires each recorded exchange VERBATIM (method + body + all
 *  original headers) under each LOW-privilege context, and diffs the response
 *  against the high-priv baseline to produce the enforcement verdict:
 *
 *    enforced    — low-priv context got denied (401/403/redirect-to-login or a
 *                  denial-shaped 2xx) while the baseline succeeded
 *    bypassed    — low-priv context got the SAME successful-looking response
 *                  as the baseline (status class + body fingerprint match)
 *    unknown     — inconclusive differential (needs manual fingerprints)
 *
 *  The whole point: roleMatrix only GETs endpoint paths; this replays the
 *  real POST/PUT/PATCH/DELETE traffic with real bodies — the mutations an
 *  attacker would actually steal. Deterministic, no LLM. */

export interface AuthzReplayInput {
  /** traffic outputRoot (contains traffic.ndjson + blobs/) recorded as the
   *  high-privilege user (or with per-exchange role provenance). */
  readonly recordRoot: string;
  readonly outputRoot: string;
  /** role name -> credential replay context. Same syntax as roleMatrix:
   *  bare "Cookie: a=b" / "Authorization: Bearer x" / raw values. */
  readonly roles: Record<string, string>;
  /** Extra per-role header overrides (e.g. { "x-tenant": "acme" }). */
  readonly roleHeaders?: Record<string, Record<string, string>>;
  /** Exchange id filter; default: all exchanges with a recorded response. */
  readonly exchangeIds?: readonly string[];
  /** Restrict replay to these methods (default: GET/POST/PUT/PATCH/DELETE). */
  readonly methods?: readonly string[];
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly maxExchanges?: number;
  /** Manual enforcement fingerprints (Autorie detectors): body strings or
   *  regex sources that mark a response as a denial for this app. */
  readonly denyFingerprints?: readonly string[];
  /** Skip replaying mutating requests (POST/PUT/PATCH/DELETE) — read-only
   *  authorization audit. Default: false (recorded traffic IS the authz
   *  question; replays are the point). */
  readonly readOnly?: boolean;
  /** Fire the replays. Default true; set false for a dry inventory of what
   *  WOULD be replayed per role. */
  readonly apply?: boolean;
  /** Per-role canary markers (Authz-ExeC identity markers): strings exclusive
   *  to that principal (tenant name, seeded test data). Another role's marker
   *  appearing in a replay body is content-level proof of cross-principal
   *  leakage — checked before all structural comparisons. */
  readonly markers?: Record<string, readonly string[]>;
  /** Add a pseudo-role "__anonymous__" that strips ALL credential headers
   *  (the unauthenticated third state): anonymous ≈ baseline → the
   *  endpoint is public (downgrades bypass noise); anonymous denied while a
   *  role is bypassed → confidence upgrade. Default: true. */
  readonly anonymous?: boolean;
}

export interface EnforcementCell {
  readonly exchangeId: string;
  readonly method: string;
  readonly url: string;
  readonly role: string;
  readonly baselineStatus: number;
  readonly replayStatus: number;
  /** Final landing path differed (redirect-to-login chains) — auth redirect. */
  readonly redirectedAway: boolean;
  readonly verdict: "enforced" | "bypassed" | "suspect" | "unknown";
  readonly note: string;
}

export interface AuthzReplayResult {
  readonly replayed: number;
  readonly cells: EnforcementCell[];
  readonly bypassed: EnforcementCell[];
  readonly enforced: EnforcementCell[];
  readonly unknown: EnforcementCell[];
  readonly artifacts: { path: string; bytes: number }[];
}

/** Headers that must never be replayed verbatim: the credential carriers
 *  (replaced per-role), hop-by-hop, and length/identity headers tied to the
 *  original request bytes. */
const CREDENTIAL_HEADER_RE = /^(cookie|authorization|proxy-authorization|x-api-key|api-key|apikey|x-auth-token|x-access-token|x-csrf-token|x-xsrf-token)$/i;
const HOP_HEADERS = new Set([
  "host", "content-length", "connection", "transfer-encoding", "keep-alive", "upgrade",
  "proxy-authorization", "proxy-connection", "te", "trailer",
  // Conditional validators: replaying a recorded If-None-Match yields 304 empty
  // bodies that mismatch every fingerprint and drown the diff in unknown
  // (304-prevention handling).
  "if-none-match", "if-modified-since",
]);

const credentialHeaders = (roleHeader: string): Record<string, string> => {
  const isAuthHeader = /^authorization\s*:/i.test(roleHeader);
  const isCookieHeader = /^cookie\s*:/i.test(roleHeader);
  const isBearerValue = /^bearer\s+\S/i.test(roleHeader);
  if (isAuthHeader || isBearerValue) {
    return { authorization: roleHeader.replace(/^authorization\s*:\s*/i, "") };
  }
  return { cookie: isCookieHeader ? roleHeader.replace(/^cookie\s*:\s*/i, "") : roleHeader };
};

/** A 2xx that is actually a denial in disguise — same discipline as
 *  roleMatrix (content, not bare status). */

/** Raw recorded body text, or null when the blob is absent. */
const readRawBlob = async (recordRoot: string, hash: string | null): Promise<string | null> => {
  if (!hash) return null;
  try {
    return await readFile(join(recordRoot, "blobs", hash.slice(0, 2), `${hash}.bin`), "utf8");
  } catch { return null; }
};

/** percentage_match: flatten JSON to key→value-set, fraction of keys whose
 *  value-sets are equal. Non-JSON degrades to 0 (structural tier handles it). */
const IDENTITY_KEY_RE = /(?:owner|object|tenant|user|account|identity|uuid|guid|principal|subject|email|username|phone|^id$)/i;
const keyValueDiff = (a: string, b: string | null): { match: number; identityDrift: boolean; driftedKeys: string[] } => {
  const drifted: string[] = [];
  if (b === null) return { match: 0, identityDrift: false, driftedKeys: [] };
  const flat = (s: string): Map<string, Set<string>> | null => {
    try {
      const out = new Map<string, Set<string>>();
      const walk = (o: unknown, prefix: string): void => {
        if (o && typeof o === "object") {
          if (Array.isArray(o)) { o.forEach((x) => walk(x, prefix)); return; }
          for (const [k, v] of Object.entries(o as Record<string, unknown>)) {
            const key = `${prefix}.${k}`;
            const leaf = v && typeof v === "object" ? null : String(v);
            if (leaf !== null) {
              if (!out.has(key)) out.set(key, new Set());
              out.get(key)!.add(leaf);
            }
            walk(v, key);
          }
        }
      };
      walk(JSON.parse(s), "");
      return out;
    } catch { return null; }
  };
  const fa = flat(a);
  const fb = flat(b);
  if (fa === null || fb === null || fa.size === 0 || fb.size === 0) return { match: 0, identityDrift: false, driftedKeys: [] };
  let eq = 0;
  for (const [k, va] of fa) {
    const vb = fb.get(k);
    if (vb === undefined) continue;
    if (va.size === vb.size && [...va].every((x) => vb.has(x))) eq++;
    else if (IDENTITY_KEY_RE.test(k.split(".").at(-1) ?? "")) drifted.push(k);
  }
  const match = eq / Math.max(fa.size, fb.size);
  return { match, identityDrift: drifted.length > 0, driftedKeys: drifted };
};

/** Normalized recorded body text, or null when the blob is absent. */
const readNormalizedBlob = async (recordRoot: string, hash: string | null): Promise<string | null> => {
  if (!hash) return null;
  try {
    const raw = await readFile(join(recordRoot, "blobs", hash.slice(0, 2), `${hash}.bin`), "utf8");
    return normalizeBody(raw);
  } catch { return null; }
};

const DENIAL_BODY_RE = /access[- ]?denied|forbidden|unauthori[sz]ed|permission denied|not allowed|insufficient|you don't have|login required|请登录|无权|没有权限/i;

const fingerprint = (status: number, bodyHash: string, hasBody: boolean): string =>
  `${Math.floor(status / 100)}:${hasBody ? bodyHash.slice(0, 12) : "nobody"}`;

interface RecordedExchange {
  readonly id: string;
  readonly method: string;
  readonly url: string;
  readonly reqHeaders: Record<string, string>;
  readonly reqBodyHash: string | null;
  readonly status: number | null;
  readonly respBodyHash: string | null;
}

const loadBlob = async (recordRoot: string, hash: string | null): Promise<string | null> => {
  if (!hash) return null;
  try {
    return await readFile(join(recordRoot, "blobs", hash.slice(0, 2), `${hash}.bin`), "utf8");
  } catch { return null; }
};

export const replayAuthz = async (input: AuthzReplayInput): Promise<AuthzReplayResult> => {

  const lines = (await readFile(join(input.recordRoot, "traffic.ndjson"), "utf8")).split("\n").filter(Boolean);
  const all: RecordedExchange[] = [];
  for (const l of lines) {
    try { all.push(JSON.parse(l) as RecordedExchange); } catch { /* torn line */ }
  }
  const methods = new Set((input.methods ?? ["GET", "POST", "PUT", "PATCH", "DELETE"]).map((m) => m.toUpperCase()));
  const mutating = new Set(["POST", "PUT", "PATCH", "DELETE"]);
  const exchanges = all
    .filter((e) => methods.has(e.method.toUpperCase()))
    .filter((e) => e.status != null && e.status >= 200 && e.status < 400) // baseline must have succeeded
    .filter((e) => (input.readOnly ? !mutating.has(e.method.toUpperCase()) : true))
    .filter((e) => (input.exchangeIds ? input.exchangeIds.includes(e.id) : true))
    .slice(0, input.maxExchanges ?? 25);

  const roleNames = Object.keys(input.roles);
  // Anonymous third state: strip ALL credential carriers, inject
  // nothing — separates public endpoints from real cross-principal access.
  const withAnonymous = input.anonymous !== false;
  const replayRoles = withAnonymous ? [...roleNames, "__anonymous__"] : roleNames;
  // denyFingerprints accept literal strings and regex sources: only entries
  // with NO regex metacharacters are literal-escaped; anything else compiles
  // as a regex (the documented contract).
  const extraDeny = (input.denyFingerprints ?? []).map((f) => (/[\\^$.*+?()[\]{}|]/.test(f) ? f : f.replace(/[/\\^$*+?.()|[\]{}]/g, (c) => `\\${c}`)));
  const opts = { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10000 };
  const cells: EnforcementCell[] = [];
  // Credential-expiry circuit breaker: a role whose replays
  // ALL come back 401 with login-ish shape has an expired session — continuing
  // manufactures a page of false "enforced" verdicts. After 5 consecutive
  // denials the role is marked session-expired and its remaining exchanges are
  // skipped with an explicit marker (never silently recorded as enforced).
  const denialStreak: Record<string, number> = {};
  const expiredRoles = new Set<string>();

  if (input.apply === false) {
    // Dry inventory: what would be replayed per role.
    for (const e of exchanges) for (const role of roleNames) {
      cells.push({ exchangeId: e.id, method: e.method, url: e.url, role, baselineStatus: e.status ?? 0, replayStatus: -1, redirectedAway: false, verdict: "unknown", note: "dry-run inventory" });
    }
  } else {
    for (const e of exchanges) {
      // Conditional/No-Content baselines carry no diffable body — skip rather
      // than pollute the matrix (ignore 304 noise).
      if (e.status === 304 || e.status === 204) {
        cells.push({ exchangeId: e.id, method: e.method, url: e.url, role: "-", baselineStatus: e.status ?? 0, replayStatus: 0, redirectedAway: false, verdict: "unknown", note: "skip: conditional/no-content baseline" });
        continue;
      }
      const body = await loadBlob(input.recordRoot, e.reqBodyHash);
      if (e.reqBodyHash && body == null) {
        // Missing request blob: replaying bodyless would draw a 400/422 that
        // masquerades as "enforced". Record as unknown-skip, not a verdict.
        for (const role of roleNames) {
          cells.push({ exchangeId: e.id, method: e.method, url: e.url, role, baselineStatus: e.status ?? 0, replayStatus: -1, redirectedAway: false, verdict: "unknown", note: "skip: recorded request body blob missing" });
        }
        continue;
      }
      const baseHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(e.reqHeaders)) {
        const lk = k.toLowerCase();
        if (CREDENTIAL_HEADER_RE.test(lk) || HOP_HEADERS.has(lk)) continue;
        baseHeaders[lk] = v;
      }
      // LIVE baseline first: the recorded response may be stale — the
      // resource may have changed, or the recorded session may already have
      // been denied. Re-fire the ORIGINAL recorded request once under the
      // recorded credentials; every role verdict is diffed against THIS, with
      // the recorded blob kept only as secondary structural reference.
      const liveBaseHeaders: Record<string, string> = {};
      for (const [k, v] of Object.entries(e.reqHeaders)) {
        if (HOP_HEADERS.has(k.toLowerCase())) continue;
        liveBaseHeaders[k.toLowerCase()] = v;
      }
      const liveBase = await request(e.url, { ...opts, method: e.method, headers: liveBaseHeaders, body: body ?? undefined });
      const liveJudge = judge({}, { ...liveBase, url: e.url }, { requestedPath: new URL(e.url).pathname });
      // A login wall / WAF page / shell as the live baseline = the recorded session is dead or the
      // edge is blocking: no second stability fetch, no role replays.
      const liveBase2 = liveBase.status > 0 && liveBase.status < 400 && liveJudge.kind === "hit" ? await request(e.url, { ...opts, method: e.method, headers: liveBaseHeaders, body: body ?? undefined }) : liveBase;
      const liveStable = liveBase.status > 0 && liveBase2.sha256 === liveBase.sha256;
      if (liveBase.status === 0 || liveBase.status >= 400 || (liveBase.complete ?? true) === false || !liveStable || liveJudge.kind === "miss") {
        for (const role of replayRoles) {
          cells.push({ exchangeId: e.id, method: e.method, url: e.url, role, baselineStatus: e.status ?? 0, replayStatus: -1, redirectedAway: false, verdict: "unknown", note: `skip: live baseline failed (${liveBase.status || (liveBase.complete === false ? "incomplete" : liveStable ? "unreachable" : "unstable")}) — recorded verdict may be stale` });
        }
        continue;
      }
      for (const role of replayRoles) {
        if (expiredRoles.has(role)) {
          cells.push({ exchangeId: e.id, method: e.method, url: e.url, role, baselineStatus: e.status ?? 0, replayStatus: -1, redirectedAway: false, verdict: "unknown", note: "skip: session-expired (circuit breaker)" });
          continue;
        }
        // Anonymous: no injected credentials AND strip any residual credential
        // carriers from the recorded baseline headers.
        const headers = role === "__anonymous__"
          ? Object.fromEntries(Object.entries(baseHeaders).filter(([k]) => !CREDENTIAL_HEADER_RE.test(k)))
          : { ...credentialHeaders(input.roles[role]!), ...(input.roleHeaders?.[role] ?? {}), ...baseHeaders };
        const r = await request(e.url, { ...opts, method: e.method, headers, body: body ?? undefined });
        if (r.status === 0) {
          cells.push({ exchangeId: e.id, method: e.method, url: e.url, role, baselineStatus: e.status ?? 0, replayStatus: 0, redirectedAway: false, verdict: "unknown", note: `unreachable: ${r.error ?? "network"}` });
          continue;
        }
        // Generic shapes are decided once, in core/verdict: login redirect / login page / WAF block /
        // deniedish 200 / shell page. The module keeps what is specific to authz replay: canary
        // markers, the fingerprint / normalized / key-value tiers, the anonymous downgrade and the
        // session-expiry circuit breaker.
        // Same reachability band as the exchange filter (202): 2xx AND 3xx — a 3xx baseline is a reachable resource.
        const baseSuccess = liveBase.status >= 200 && liveBase.status < 400;
        // No `unchanged` reference for judge here: for authz replay "same as the baseline" IS the
        // bypass evidence — the module's fingerprint/normalized/key-value tiers decide that. judge only
        // names the generic non-evidence shapes (login/WAF/deniedish/shell/redirect).
        const j = judge({}, { ...r, url: e.url }, { requestedPath: new URL(e.url).pathname });
        const redirectedAway = j.kind === "miss" && j.reason === "login-redirect";
        const waf = j.kind === "miss" && j.reason === "waf-blocked" ? j.waf : undefined;

        let verdict: EnforcementCell["verdict"];
        let note: string;
        let kv: { match: number; identityDrift: boolean; driftedKeys: string[] } | undefined;
        // Canary markers (Authz-ExeC foreignMarkerHit): another principal's
        // exclusive string in this replay body = content-level proof of
        // cross-principal leakage. Checked FIRST — outranks all structural
        // comparisons. The BASELINE identity's markers count (that's the
        // victim's data); the replay role's own markers do NOT (self-data).
        const baseMarkerOwner = "__recorder__";
        const foreignMarkers = Object.entries(input.markers ?? {})
          .filter(([mRole]) => mRole !== role)
          .flatMap(([, ms]) => ms);
        const hitMarker = role === "__anonymous__" || role === baseMarkerOwner
          ? undefined
          : foreignMarkers.find((m) => m.length > 0 && r.body.includes(m));
        if (hitMarker !== undefined && r.status >= 200 && r.status < 300) {
          verdict = "bypassed"; note = `marker leak: foreign canary "${hitMarker.slice(0, 24)}" in response body — content-level cross-principal proof`;
        } else if (r.status === 429 || (r.status >= 500 && r.status < 600) || waf !== undefined) {
          // Infrastructure noise ≠ application authz verdict (Authz-ExeC WAF tier):
          // rate limiting / WAF / origin errors are not authorization evidence.
          verdict = "unknown"; note = waf ? `infra-blocked: waf ${waf} block page (status ${r.status}) — not an authz signal` : `infra-blocked (status ${r.status}) — not an authz signal`;
        } else if (redirectedAway) {
          verdict = "enforced"; note = "redirected away (auth wall)";
        } else if (r.status === 401 || r.status === 403) {
          verdict = "enforced"; note = `denied with ${r.status}`;
          if (role !== "__anonymous__") {
            denialStreak[role] = (denialStreak[role] ?? 0) + 1;
            const loginWall = DENIAL_BODY_RE.test(r.body.slice(0, 2048)) || (r.headers?.["www-authenticate"] ?? "") !== "";
            if (r.status === 401 && denialStreak[role]! >= 5 && loginWall) {
              expiredRoles.add(role);
              note = "denied with 401 — session-expired suspected, role circuit-broken (remaining exchanges skipped)";
            }
          }
        } else if ((j.kind === "miss" && (j.reason === "deniedish-200" || j.reason === "shell-page" || j.reason === "login-page"))
                   || (r.status >= 200 && r.status < 300 && extraDeny.some((f) => new RegExp(f).test(r.body.slice(0, 4096))))) {
          verdict = "enforced"; note = j.kind === "miss" ? `2xx denial-shaped answer (${j.reason})` : "2xx matches a deny fingerprint supplied for this app";
        } else if ((r.status >= 200 && r.status < 300) && ["[]", "{}", ""].includes(r.body.trim()) && baseSuccess && liveBase.body.trim() !== "") {
          // Empty success on a LIVE baseline that HAD content = row-level
          // filtering, a soft denial ("empty success" tier). Judged against the
          // live baseline, not the recording — the recorded body may be stale.
          verdict = "enforced"; note = "2xx empty body (row-level filtered) while baseline had content";
        } else if ((r.status >= 200 && r.status < 300) && baseSuccess) {
          // Low-priv got a SUCCESS-shaped response for a resource the baseline
          // (high-priv) accessed. Same fingerprint = same content = bypass;
          // different fingerprint but still 2xx = needs eyes.
          // Live baseline fingerprint must use the SAME format as the replay
          // side (status-class prefix + hash prefix) — a "2l:"-prefixed string
          // can never equal fingerprint()'s "N:"-prefixed output.
          const baseFp = fingerprint(liveBase.status, liveBase.sha256, liveBase.bytes > 0);
          const liveRaw = liveBase.body;
          const baseRawForKv = liveRaw !== "" ? liveRaw : await readRawBlob(input.recordRoot, e.respBodyHash);
          const replayFp = fingerprint(r.status, r.sha256, r.bytes > 0);
          // Volatile-normalized second opinion: identical after stripping
          // timestamps/request-ids/nonces → same content. The normalized
          // recorded blob (readNormalizedBlob) is compared against the
          // normalized replay body — both sides use the same pipeline.
          const nReplay = normalizeBody(r.body);
          const nBase = liveRaw !== "" ? normalizeBody(liveRaw) : await readNormalizedBlob(input.recordRoot, e.respBodyHash);
          const sim = nBase === null ? 0 : tokenSimilarity(nReplay, nBase);
          if (baseFp === replayFp) {
            verdict = "bypassed"; note = "same response fingerprint as baseline";
          } else if (nBase !== null && sim >= 0.9 && (kv = keyValueDiff(r.body, baseRawForKv)).identityDrift) {
            // Normalization stripped the volatile noise AND the owner identity
            // with it — a normalized match with raw identity drift is the
            // own-profile shape, not proof.
            verdict = "suspect"; note = `normalized bodies match (sim ${sim.toFixed(2)}) but identity fields drifted (${kv.driftedKeys.slice(0, 3).join(",")}) — candidate, needs marker/policy proof`;
          } else if (nBase !== null && sim >= 0.9) {
            verdict = "bypassed"; note = `normalized bodies match (token similarity ${sim.toFixed(2)} — volatile noise stripped)`;
          } else if (nBase !== null && (kv = keyValueDiff(r.body, baseRawForKv)).match >= 0.9 || (kv = keyValueDiff(r.body, baseRawForKv)).identityDrift && kv.match >= 0.6) {
            // percentage_match is a CANDIDATE tier, never proof: high key
            // overlap with identity-field drift is exactly the shape of both a
            // legitimate own-profile response AND a cross-principal leak. Only
            // canary markers or an explicit policy can confirm; without them
            // this stays suspect for manual verification.
            verdict = kv.identityDrift ? "suspect" : "bypassed";
            note = kv.identityDrift
              ? `key-value match ≥90% with identity-field drift (${kv.driftedKeys.slice(0, 3).join(",")}) — candidate, needs marker/policy proof`
              : `key-value match ≥90% (no identity-field drift)`;
          } else {
            verdict = "unknown"; note = `2xx but body differs from baseline (${replayFp} vs ${baseFp}, sim ${sim.toFixed(2)}) — manual check`;
          }
        } else if (j.kind === "miss") {
          verdict = "unknown"; note = `non-evidence answer (${j.reason}: ${j.evidence})`;
        } else if (r.status === 404) {
          // ACL-based invisibility: 404 for a resource the baseline reached
          // is hidden-or-missing, never a confirmed denial (fail-open-to-unknown).
          verdict = "unknown"; note = "404 — hidden-or-missing, ACL-based invisibility is plausible";
        } else if (r.status >= 400 && r.status < 500) {
          verdict = "enforced"; note = `client error ${r.status}`;
        } else {
          verdict = "unknown"; note = `status ${r.status} — inconclusive`;
        }
        if (verdict !== "enforced") denialStreak[role] = 0; // live evidence the session works
        cells.push({ exchangeId: e.id, method: e.method, url: e.url, role, baselineStatus: e.status ?? 0, replayStatus: r.status, redirectedAway, verdict, note });
        if (role === "__anonymous__" && verdict === "bypassed") {
          // Anonymous got the SAME content as the recorded baseline → the
          // endpoint is public; ANY role that also read it is not a finding.
          // Rewrite this exchange's role cells from bypassed → public noise.
          for (const c of cells) {
            if (c.exchangeId === e.id && c.verdict === "bypassed" && c.role !== "__anonymous__") {
              (c as { verdict: EnforcementCell["verdict"]; note: string }).verdict = "unknown";
              (c as { note: string }).note = "downgraded: endpoint is public (anonymous replay read the same content)";
            }
          }
        }
      }
    }
  }

  // An anonymous read of a PUBLIC endpoint records the public access on its own cell but is not
  // a cross-principal bypass — it must not count as a finding.
  const publicExchange = new Set(cells.filter((c) => c.role === "__anonymous__" && c.verdict === "bypassed").map((c) => c.exchangeId));
  const bypassed = cells.filter((c) => c.verdict === "bypassed" && !(c.role === "__anonymous__" && publicExchange.has(c.exchangeId)));
  const enforced = cells.filter((c) => c.verdict === "enforced");
  const unknown = cells.filter((c) => c.verdict === "unknown");
  const artifact = await writeJson(input.outputRoot, "authz_replay.json", { replayed: exchanges.length, cells, bypassed, enforced, unknown });
  return { replayed: exchanges.length, cells, bypassed, enforced, unknown, artifacts: [artifact] };
};

