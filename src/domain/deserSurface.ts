import { request, type FetchResult } from "../core/http.js";
import { writeJson } from "../core/artifacts.js";
import { charSimilarity, normalizeBody } from "../core/text.js";
import { judge, type MissReason, type Verdict } from "../core/verdict.js";

/** Deserialization surface: where does the app accept a serialized object and
 *  try to parse it? Passive scan (serialized blobs already in cookies/params,
 *  ASP.NET ViewState without MAC) plus active differential injection of Java
 *  stream / PHP object / pickle / YAML-tag payloads per parameter and cookie.
 *  A parse-error signature or a 500 the baseline doesn't produce = the value
 *  reaches a deserializer. The parser-error regex, the 500-vs-baseline oracle
 *  and the "body changed" similarity are module-local; whether a response is a
 *  login wall / WAF block / soft-404 / redirect — a shape that can neither
 *  carry a parser error nor count as "the value was consumed" — is decided by
 *  core/verdict. */

export interface DeserInput {
  readonly url: string;
  readonly outputRoot: string;
  readonly params?: readonly string[];
  readonly cookieName?: string;
  readonly cookie?: string;
  readonly proxy?: string;
  readonly timeoutMs?: number;
}

export type DeserVerdict = "reaches-deserializer" | "parsed" | "rejected" | "unknown";

export interface DeserProbe {
  readonly carrier: string;
  readonly format: string;
  readonly status: number;
  readonly verdict: DeserVerdict;
  readonly evidence: string;
}

export interface DeserResult {
  readonly passive: { carrier: string; format: string; value: string }[];
  readonly viewState: { present: boolean; mac: boolean; eventValidation: boolean };
  readonly probes: DeserProbe[];
  readonly exploitable: readonly DeserProbe[];
  readonly artifacts: { path: string; bytes: number }[];
}

// Java serialized empty HashMap, PHP serialized stdClass, pickle protocol 4
// list, and a YAML python tag.
const PAYLOADS: { format: string; value: string }[] = [
  { format: "java", value: "rO0ABXNyABFqYXZhLnV0aWwuSGFzaE1hcAUH2sHDFmDRAwACRgAKbG9hZEZhY3RvckkACXRocmVzaG9sZHhwP0AAAAAAAAx3CAAAABAAAAAAeA==" },
  { format: "php", value: 'O:8:"stdClass":1:{s:1:"a";s:1:"b";}' },
  { format: "pickle", value: "gASVDQAAAAAAAABdlIwGdmVycmljlGEu" },
  { format: "yaml", value: '!!python/object/apply:os.system ["id"]' },
];

const ERROR_SIG = /(ClassNotFoundException|InvalidClassException|ObjectInputStream|java\.io\.|Unserialize|unserialize\(\)|Cannot deserialize|deserializ|pickle|UnpicklingError|SafeConstructor|ConstructorError|yaml\.|unknown object|__PHP_Incomplete_Class)/i;
const SERIALIZED_VALUE = [/^rO0AB/, /^O:\d+:/, /^a:\d+:/, /^gASV/, /^eyJ/];

/** "Body changed" threshold for the parsed verdict, after masking the payload's own reflection. */
const PARSED_SIM_MAX = 0.9;
/** Reasons for which a response is a generic non-evidence page. A plain 4xx/5xx is NOT in this set:
 *  an error page is a legitimate probe outcome (the 500 oracle below depends on it). */
const NON_EVIDENCE: ReadonlySet<MissReason> = new Set<MissReason>(["waf-blocked", "login-redirect", "login-page", "soft-404", "shell-page", "deniedish-200", "redirect"]);
const carriesEvidence = (v: Verdict): boolean => v.kind === "hit" || !NON_EVIDENCE.has(v.reason);

/** The body with the carrier's own value removed, so a page that merely echoes the
 *  input back is not mistaken for one that consumed it. Both raw and URL-encoded forms. */
const maskValue = (body: string, value: string): string => {
  let out = body.split(value).join("");
  try { out = out.split(encodeURIComponent(value)).join(""); } catch { /* ignore */ }
  return out;
};

export const probeDeser = async (input: DeserInput): Promise<DeserResult> => {
  const u = new URL(input.url);
  const cookieJar = (): Record<string, string> => (input.cookie ? { cookie: input.cookie } : {});
  const get = (url: string) => request(url, { headers: cookieJar(), proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 256 * 1024 });

  const passive: DeserResult["passive"] = [];
  for (const [name, value] of u.searchParams.entries()) {
    for (const re of SERIALIZED_VALUE) if (re.test(value)) { passive.push({ carrier: `query:${name}`, format: "serialized", value: value.slice(0, 60) }); break; }
  }
  // Cookie header/cookie set passed by the caller.
  const cookieText = input.cookie ?? "";
  for (const pair of cookieText.split(/;\s*/)) {
    const eq = pair.indexOf("=");
    if (eq < 0) continue;
    const value = pair.slice(eq + 1);
    for (const re of SERIALIZED_VALUE) if (re.test(value)) { passive.push({ carrier: `cookie:${pair.slice(0, eq)}`, format: "serialized", value: value.slice(0, 60) }); break; }
  }

  const page = await get(u.href);
  const viewState = { present: /__VIEWSTATE/.test(page.body), mac: /__VIEWSTATEMAC/.test(page.body), eventValidation: /__EVENTVALIDATION/.test(page.body) };

  const probes: DeserProbe[] = [];
  const params = input.params?.length ? input.params : [...u.searchParams.keys()];
  const carriers: { carrier: string; send: (value: string) => Promise<FetchResult> }[] = [];
  for (const p of params) {
    carriers.push({
      carrier: `query:${p}`,
      send: async (v) => { const c = new URL(u.href); c.searchParams.set(p, v); return get(c.href); },
    });
  }
  if (input.cookieName) {
    carriers.push({
      carrier: `cookie:${input.cookieName}`,
      send: async (v) => { const cookie = input.cookie ? `${input.cookie}; ${input.cookieName}=${encodeURIComponent(v)}` : `${input.cookieName}=${encodeURIComponent(v)}`; return request(u.href, { headers: { cookie }, proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 256 * 1024 }); },
    });
  }

  for (const c of carriers) {
    const baseline = await c.send("velric-baseline");
    const requestedPath = u.pathname;
    const verdictOn = (r: FetchResult): Verdict => judge({ unchanged: baseline }, r, { requestedPath });
    // A baseline that is itself a non-content page (login wall, redirect, WAF) calibrates nothing:
    // every comparison against it would be noise, so the probes are reported as unknown.
    const baseNonEvidence = !carriesEvidence(verdictOn(baseline));
    const baseNorm = normalizeBody(maskValue(baseline.body, "velric-baseline"));
    for (const p of PAYLOADS) {
      const r = await c.send(p.value);
      const sig = ERROR_SIG.exec(r.body)?.[0];
      const v = verdictOn(r);
      let verdict: DeserVerdict = "unknown";
      let evidence = `${r.status}, sim ${charSimilarity(normalizeBody(r.body), baseNorm).toFixed(2)}`;
      if (baseNonEvidence || !carriesEvidence(v)) {
        // judge names the shape: a login wall or WAF page that happens to contain "pickle"/"yaml." is not a parser.
        verdict = "unknown";
        evidence = v.kind === "miss" ? `${r.status}, ${v.reason}: ${v.evidence}` : `${r.status}, baseline not calibratable`;
      } else if (sig) { verdict = "reaches-deserializer"; evidence = `${r.status}, parser error "${sig}"`; }
      else if (baseline.status < 400 && r.status >= 500) { verdict = "reaches-deserializer"; evidence = `${r.status} on serialized input (baseline ${baseline.status})`; }
      else {
        // Compare with the payload's own reflection masked out: an echoed value is not a consumed value.
        const sim = baseline.body ? charSimilarity(normalizeBody(maskValue(r.body, p.value)), baseNorm) : 0;
        if (r.status === baseline.status && sim < PARSED_SIM_MAX) { verdict = "parsed"; evidence = `${r.status}, body changed beyond reflection (sim ${sim.toFixed(2)}) — value consumed`; }
        else if (r.status === baseline.status) { verdict = "rejected"; evidence = `${r.status}, no change`; }
        else { verdict = "unknown"; evidence = `${r.status} vs baseline ${baseline.status}, no parser signature`; }
      }
      probes.push({ carrier: c.carrier, format: p.format, status: r.status, verdict, evidence });
    }
  }

  const exploitable = probes.filter((p) => p.verdict === "reaches-deserializer");
  const artifact = await writeJson(input.outputRoot, "deser_surface.json", { url: input.url, passive, viewState, probes, exploitable });
  return { passive, viewState, probes, exploitable, artifacts: [artifact] };
};
