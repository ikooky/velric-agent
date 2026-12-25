import { request, type FetchResult } from "../core/http.js";
import { dualBaseline } from "../core/baseline.js";
import { judge, type MissReason } from "../core/verdict.js";
import { writeJson } from "../core/artifacts.js";
import { charSimilarity, normalizeBody } from "../core/text.js";

/** Account enumeration oracles. The world splits in two: servers that answer
 *  "user exists" differently for a valid account (status or text), and servers
 *  that don't. Two baselines — a known-good account with a wrong password and
 *  a random account — decide per candidate; "same as both" is logged as a
 *  blind oracle, not a false positive. Works on login, registration and reset
 *  forms; registration enumerates the opposite way (taken vs available).
 *  Every response (baselines included) is screened by core/verdict first: a
 *  WAF page or a login wall answering every user identically is a blind
 *  oracle, never "exists". */

export type EnumMode = "login" | "register" | "reset";

export interface EnumInput {
  readonly url: string;
  readonly bodyTemplate: string;
  readonly mode: EnumMode;
  /** Known-valid account (baseline). */
  readonly knownUser: string;
  readonly candidates: readonly string[];
  readonly outputRoot: string;
  readonly password?: string;
  readonly contentType?: string;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly headers?: Record<string, string>;
}

export interface EnumRow {
  readonly user: string;
  readonly status: number;
  readonly similarityKnown: number;
  readonly similarityRandom: number;
  readonly verdict: "exists" | "absent" | "ambiguous";
  readonly evidence: string;
}

export interface EnumResult {
  readonly mode: EnumMode;
  readonly oracle: boolean;
  readonly rows: EnumRow[];
  readonly existing: readonly string[];
  readonly artifacts: { path: string; bytes: number }[];
}

/** Body text that only a server that KNOWS the account emits. Deliberately
 *  excludes neutral "if the account exists…" wording — that is the
 *  anti-enumeration answer and must not count as evidence. */
const VALID_HINTS = /(already (?:registered|taken|exists)|e-?mail (?:already )?(?:in use|exists)|user(?:name)? (?:already )?(?:taken|exists)|account (?:already )?exists(?! a)|reset (?:link|email) (?:has been )?sent to|check your (?:e-?mail|inbox))/i;
const ABSENT_HINTS = /(not found|no (?:such )?(?:user|account)|unknown (?:user|account)|does ?n[o']t exist|unregistered|no account)/i;

/** Verdict reasons that mean "this response never reached the application's
 *  account logic" — a WAF page, a login wall, a shell. A status-level denial
 *  (401/403 wrong password, 404 no such user) is NOT in this set: for an
 *  enumeration oracle the 401-vs-404 split IS the signal. */
const NEVER_REACHED_APP = new Set<MissReason>(["waf-blocked", "login-page", "shell-page", "deniedish-200", "login-redirect"]);
/** Reasons that mean "a generic wall answered, identical for every user". */
const GENERIC_WALL = new Set<MissReason>(["login-page", "shell-page", "deniedish-200"]);

const missReason = (r: FetchResult): MissReason | undefined => { const j = judge({}, r); return j.kind === "miss" ? j.reason : undefined; };

export const probeUserEnum = async (input: EnumInput): Promise<EnumResult> => {
  const ct = input.contentType ?? (input.bodyTemplate.trim().startsWith("{") ? "application/json" : "application/x-www-form-urlencoded");
  const headers = (): Record<string, string> => ({ "content-type": ct, ...(input.headers ?? {}) });
  const isJson = ct.includes("json");
  const enc = (v: string): string => (isJson ? v : encodeURIComponent(v));
  const send = async (user: string): Promise<FetchResult> => {
    const body = input.bodyTemplate
      .replaceAll("{USER}", enc(user))
      .replaceAll("{EMAIL}", enc(user))
      .replaceAll("{PASS}", enc(input.password ?? "Velric!wrong1"));
    return request(input.url, { method: "POST", body, headers: headers(), proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 256 * 1024 });
  };

  // Two references decide the oracle: a known-good account and a random one.
  const base = await dualBaseline(() => send(input.knownUser), () => send(`velric-nouser-${Date.now().toString(36)}@invalid.test`));
  const { known, random } = base;
  const knownNorm = normalizeBody(known.body);
  const randomNorm = normalizeBody(random.body);
  const knownValidish = VALID_HINTS.test(known.body) || known.status !== random.status;
  // The oracle is blind when a reference never reached the app, or when BOTH
  // references are the same generic wall (dualBaseline's body distance alone
  // is fooled by a login page that echoes the username back).
  const knownWhy = missReason(known);
  const randomWhy = missReason(random);
  const blind = known.status === 0 || random.status === 0 || (knownWhy !== undefined && NEVER_REACHED_APP.has(knownWhy)) || (randomWhy !== undefined && NEVER_REACHED_APP.has(randomWhy)) || (knownWhy !== undefined && GENERIC_WALL.has(knownWhy) && knownWhy === randomWhy);
  const oracle = !blind && (base.oracle !== "none" || knownValidish);
  const rows: EnumRow[] = [];
  const existing: string[] = [];

  for (const user of input.candidates) {
    const r = await send(user);
    const simKnown = charSimilarity(normalizeBody(r.body), knownNorm);
    const simRandom = charSimilarity(normalizeBody(r.body), randomNorm);
    // Generic non-evidence (WAF block, login wall, shell, transport error) is
    // decided by core/verdict before any status or similarity is read as an
    // oracle. Status-level denials pass through: 401-vs-404 IS the oracle.
    const j = judge({}, r);
    const why = j.kind === "miss" ? j.reason : undefined;
    const readable = r.status !== 0 && (why === undefined || !NEVER_REACHED_APP.has(why));
    const hintValid = readable && VALID_HINTS.test(r.body);
    const hintAbsent = readable && ABSENT_HINTS.test(r.body);
    let verdict: EnumRow["verdict"] = "ambiguous";
    let evidence = readable ? "" : j.evidence;
    if (hintValid) verdict = "exists";
    else if (hintAbsent) verdict = "absent";
    else if (!readable) verdict = "ambiguous";
    else if (input.mode === "register") {
      // Registration semantics invert: 2xx = free, 409/400/422 = taken.
      if (r.status >= 200 && r.status < 300) verdict = "absent";
      else if ([400, 409, 422].includes(r.status)) verdict = "exists";
    } else if (oracle && known.status !== random.status) {
      // Status is the oracle: matching the valid baseline means the account exists.
      if (r.status === known.status) verdict = "exists";
      else if (r.status === random.status) verdict = "absent";
    } else if (oracle && simKnown > simRandom + 0.02) verdict = "exists";
    else if (oracle && simRandom > simKnown + 0.02) verdict = "absent";
    // (No status-tie fallback: a candidate that merely shares the known
    //  baseline's status — on a server where every user does — is ambiguous.)
    if (!evidence) evidence = hintValid ? "valid-user message" : hintAbsent ? "not-found message" : `sim known ${simKnown.toFixed(2)} vs random ${simRandom.toFixed(2)}, status ${r.status}`;
    if (verdict === "exists") existing.push(user);
    rows.push({ user, status: r.status, similarityKnown: Number(simKnown.toFixed(3)), similarityRandom: Number(simRandom.toFixed(3)), verdict, evidence });
  }

  const artifact = await writeJson(input.outputRoot, "user_enum.json", { mode: input.mode, oracle, known: { status: known.status, body: known.body.slice(0, 200) }, random: { status: random.status, body: random.body.slice(0, 200) }, rows });
  return { mode: input.mode, oracle, rows, existing, artifacts: [artifact] };
};
