import { request, type FetchResult } from "../core/http.js";
import { writeJson } from "../core/artifacts.js";
import { softBaseline } from "../core/baseline.js";
import { judge, type Baseline } from "../core/verdict.js";

/** Runtime config leakage in SPAs: config.js / env.js / runtime-config.json
 *  bundles that are served in production and carry keys the build-time
 *  "secrets don't ship" advice promised they wouldn't: Stripe, Firebase,
 *  Supabase service role, Mapbox, Sentry, Auth0, internal hosts, feature
 *  flags, staging URLs. Every response is judged by core/verdict against a
 *  core/baseline soft-404 reference, so a SPA fallback page, a login wall or a
 *  denial never counts as a config file; secret recognition stays local. */

export interface ConfigLeakInput {
  readonly baseUrl: string;
  readonly outputRoot: string;
  readonly cookie?: string;
  readonly proxy?: string;
  readonly timeoutMs?: number;
}

export interface ConfigFile {
  readonly path: string;
  readonly status: number;
  readonly bytes: number;
  readonly looksLikeConfig: boolean;
  readonly secretKinds: readonly string[];
  readonly evidence: string;
}

export interface ConfigLeakResult {
  readonly files: ConfigFile[];
  readonly secrets: { path: string; kind: string; masked: string }[];
  readonly artifacts: { path: string; bytes: number }[];
}

const PATHS = [
  "/config.js", "/config.json", "/env.js", "/env.json", "/environment.js", "/runtime-config.json", "/runtime-config.js",
  "/app-config.js", "/app-config.json", "/settings.js", "/assets/config.json", "/assets/config.js", "/static/config.js",
  "/config/config.json", "/public/config.js", "/js/config.js", "/env-config.js", "/.env", "/.env.production", "/.env.local",
  "/config/env.js", "/src/config.js",
];

const SECRETS: { kind: string; re: RegExp }[] = [
  { kind: "stripe-pk", re: /pk_(?:live|test)_[A-Za-z0-9]{10,}/ },
  { kind: "stripe-sk", re: /sk_(?:live|test)_[A-Za-z0-9]{10,}/ },
  { kind: "google-api-key", re: /AIza[0-9A-Za-z_-]{30,}/ },
  // Keys optionally quoted: the Firebase SDK's JS form is `apiKey: "…"`, its JSON form is `"apiKey": "…"`.
  { kind: "firebase-config", re: /"?(?:apiKey|authDomain|projectId|storageBucket)"?\s*:\s*"[^"]{4,}"/ },
  { kind: "supabase-key", re: /eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9\.[A-Za-z0-9_-]{20,}/ },
  { kind: "mapbox-token", re: /pk\.[A-Za-z0-9_-]{40,}/ },
  { kind: "sentry-dsn", re: /https:\/\/[0-9a-f]{32}@[^"'\s]+\/\d+/ },
  { kind: "auth0-domain", re: /[a-z0-9-]+\.(?:eu\.|us\.)?auth0\.com/i },
  { kind: "aws-key", re: /AKIA[0-9A-Z]{16}/ },
  { kind: "generic-secret", re: /(?:API_KEY|apiKey|SECRET|secret|TOKEN|token|PASSWORD|password)["'\s]*[:=]\s*["'][^"']{8,}["']/ },
  { kind: "internal-host", re: /["'](?:https?:\/\/)?(?:10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|localhost:\d+)[^"']*/ },
  { kind: "staging-url", re: /["']https?:\/\/[^"']*(?:staging|stage|preprod|uat|dev)[^"']*/i },
];

const mask = (s: string): string => (s.length <= 10 ? `${s.slice(0, 3)}***` : `${s.slice(0, 6)}***${s.slice(-3)} (${s.length})`);

/** Config bundles are text: JSON, JavaScript, plain text, env files — or a body
 *  that opens like one. An HTML page is never a config file whatever it says. */
const isJsLike = (r: Pick<FetchResult, "contentType" | "body">): boolean =>
  /(json|javascript|text\/plain|octet-stream)/i.test(r.contentType) || /^[\s{([]/.test(r.body);

export const probeConfigLeak = async (input: ConfigLeakInput): Promise<ConfigLeakResult> => {
  const base = new URL(input.baseUrl).href.replace(/\/$/, "");
  const opts = { proxy: input.proxy, timeoutMs: input.timeoutMs ?? 10_000, maxBytes: 512 * 1024, identity: { kind: "cookie", value: input.cookie } as const };
  // Soft-404 reference via core/baseline (random probes must agree; request's
  // default 256K differential cap applies): the SPA fallback page is "not
  // found" for every config path, whatever it contains.
  const soft = await softBaseline(base, { proxy: opts.proxy, timeoutMs: opts.timeoutMs, identity: opts.identity });
  const baseline: Baseline = { soft };
  const files: ConfigFile[] = [];
  const secrets: ConfigLeakResult["secrets"] = [];
  for (const p of PATHS) {
    const r = await request(`${base}${p}`, opts);
    if (r.status === 404 || r.status === 0) continue;
    const j = judge(baseline, { ...r, url: `${base}${p}` }, { requestedPath: p });
    if (j.kind === "miss") {
      // A 2xx that is a login wall or a denial is recorded (the path answered)
      // but never as a config file; so are redirect/WAF/denied answers with
      // their status, as before. The fallback page every SPA serves (soft-404 /
      // shell) stays out of the list entirely.
      const record = (r.status >= 200 && r.status < 300 && j.reason !== "soft-404" && j.reason !== "shell-page") || j.reason === "redirect" || j.reason === "waf-blocked" || j.reason === "denied";
      if (record) files.push({ path: p, status: r.status, bytes: r.bytes, looksLikeConfig: false, secretKinds: [], evidence: j.evidence });
      continue;
    }
    if (!isJsLike(r)) { files.push({ path: p, status: r.status, bytes: r.bytes, looksLikeConfig: false, secretKinds: [], evidence: "not config-shaped (html page)" }); continue; }
    const kinds: string[] = [];
    for (const s of SECRETS) {
      const m = s.re.exec(r.body);
      if (!m) continue;
      kinds.push(s.kind);
      secrets.push({ path: p, kind: s.kind, masked: mask(m[1] ?? m[0]) });
    }
    files.push({ path: p, status: r.status, bytes: r.bytes, looksLikeConfig: true, secretKinds: kinds, evidence: kinds.length ? `${kinds.join(", ")}` : "config-shaped, no secret pattern" });
  }
  const artifact = await writeJson(input.outputRoot, "config_leak.json", { base, files: files.filter((f) => f.looksLikeConfig || f.status !== 200), secrets });
  return { files, secrets, artifacts: [artifact] };
};
