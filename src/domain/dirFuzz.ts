import { type FetchResult, request } from "../core/http.js";
import { discoveryOrigin, discoveryUrl } from "./pathProbe.js";
import { softBaseline } from "../core/baseline.js";
import { discover } from "../strategies/discovery.js";
import { readFile } from "node:fs/promises";
import { ensureDir, writeJson } from "../core/artifacts.js";

/** Wordlist-driven content discovery: FUZZ keyword
 *  substitution in path/param positions, auto-calibration against soft-404s
 *  (random-probe baseline via core/baseline softBaseline, taken THROUGH the
 *  FUZZ template so a prefixed app calibrates against its own 404 page),
 *  optional recursion into discovered directories, extension mutation, and
 *  multi-dimensional filtering (status/size/words/lines). Deterministic,
 *  single-threaded by default (rps-limited via the global throttle), no LLM. */

export interface DirFuzzInput {
  /** URL template containing FUZZ, e.g. https://target/FUZZ or …/api/FUZZ.json */
  readonly url: string;
  readonly outputRoot: string;
  /** wordlist file (one word per line) OR inline words. */
  readonly wordlistFile?: string;
  readonly words?: readonly string[];
  /** comma-joined extensions appended to each word (".php,.bak"). */
  readonly extensions?: readonly string[];
  /** recurse into discovered directories (default false). */
  readonly recursion?: boolean;
  readonly recursionDepth?: number;
  /** auto-calibration probes (default 2 random words). */
  readonly calibration?: number;
  /** status codes to MATCH (default 200-399). 401/403 are reported only when listed explicitly. */
  readonly matchStatus?: readonly number[];
  /** exact response sizes to FILTER OUT (learned via calibration when auto). */
  readonly filterSize?: readonly number[];
  readonly cookie?: string;
  readonly headers?: Record<string, string>;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  readonly maxWords?: number;
  readonly delayMs?: number;
}

export interface FuzzHit {
  readonly url: string;
  readonly status: number;
  readonly size: number;
  readonly words: number;
  readonly lines: number;
  readonly contentType: string;
  /** where this came from: depth and word. */
  readonly depth: number;
}

export interface DirFuzzResult {
  readonly probed: number;
  readonly hits: FuzzHit[];
  readonly calibration: { words: string[]; softStatus: number | null; softSizes: number[] };
  readonly artifacts: { path: string; bytes: number }[];
}

const DEFAULT_WORDS: readonly string[] = [
  "admin", "api", "backup", "config", "dashboard", "debug", "dev", "docs",
  "internal", "login", "panel", "private", "secret", "staging", "test",
  "uploads", "user", "console", "management", "monitor", "status", "health",
  ".git", ".env", ".svn", "cgi-bin", "phpmyadmin", "graphql", "rest",
  "v1", "v2", "swagger", "openapi.json", "robots.txt", "sitemap.xml",
  "actuator", "druid", "metrics", "info", "version", "changelog",
];

const words_of = (body: string): number => (body.match(/[^\s]+/g) ?? []).length;
const lines_of = (body: string): number => body.split("\n").length;

/** A status-0 result: softBaseline skips these, so an unbuildable calibration URL
 *  simply yields no calibration instead of a fabricated reference. */
const FAILURE: FetchResult = { url: "", finalUrl: null, status: 0, ok: false, contentType: "", headers: {}, setCookies: [], body: "", bytes: 0, sha256: "", complete: false, truncated: false, storedBytes: 0, storedHash: "", receivedBytes: 0, error: "invalid calibration url" };

/** Default match: 2xx/3xx only. 401/403 are denied — judge reports them as such;
 *  listing them explicitly keeps the old behaviour for callers who want walls mapped. */
const shouldMatch = (status: number, match: readonly number[]): boolean =>
  match.length > 0 ? match.includes(status) : status >= 200 && status < 400;

export const dirFuzz = async (input: DirFuzzInput): Promise<DirFuzzResult> => {
  await ensureDir(input.outputRoot);

  // wordlist resolution: inline > file > builtin
  let words = input.words ?? [];
  if (words.length === 0 && input.wordlistFile) {
    const t = await readFile(input.wordlistFile, "utf8").catch(() => "");
    words = t.split("\n").map((l) => l.trim()).filter((l) => l.length > 0 && !l.startsWith("#"));
  }
  if (words.length === 0) words = DEFAULT_WORDS;
  const exts = (input.extensions ?? []).map((e) => (e.startsWith(".") ? e : `.${e}`));
  const candidates = new Set<string>();
  for (const w of words.slice(0, input.maxWords ?? 500)) {
    candidates.add(w);
    for (const e of exts) candidates.add(`${w}${e}`);
  }

  const opts = { headers: input.headers, proxy: input.proxy, timeoutMs: input.timeoutMs ?? 8000, identity: { kind: "cookie", value: input.cookie } as const };
  const base = input.url.includes("FUZZ")
    ? input.url
    : input.url.replace(/\/$/, "") + "/FUZZ";
  const mk = (word: string): string => base.replace(/FUZZ/g, encodeURIComponent(word));

  // --- auto-calibration: random probes learn the soft-404 shape THROUGH the
  // template (a prefixed app's 404 page may differ from the origin root's).
  const origin = discoveryOrigin(base);
  const calWords = Array.from({ length: input.calibration ?? 2 }, () => Math.random().toString(36).slice(2, 12));
  const soft = await softBaseline(origin, {
    probes: calWords.length,
    proxy: opts.proxy, timeoutMs: opts.timeoutMs, identity: opts.identity,
    // Calibrate THROUGH the template: softBaseline hands us `${origin}/<random>`;
    // the last path segment is the random word, substituted into the FUZZ slot.
    fetch: (u) => {
      const w = new URL(u).pathname.split("/").filter(Boolean).at(-1) ?? "";
      const url = discoveryUrl(origin, mk(w));
      return url ? request(url, opts) : Promise.resolve({ ...FAILURE, url: u });
    },
  });
  const softStatus = soft?.status ?? null;
  const softSizes = soft ? [soft.bytes] : [];
  const filterSizes = new Set<number>(input.filterSize ?? []);

  const maxDepth = input.recursion ? (input.recursionDepth ?? 1) : 0;
  const hits: FuzzHit[] = [];
  let probed = 0;

  const scanOne = async (tpl: string, depth: number): Promise<void> => {
    const targets = [...candidates].map((w) => ({ url: discoveryUrl(origin, tpl.replace(/FUZZ/g, encodeURIComponent(w))), tag: w })).filter((t): t is { url: string; tag: string } => t.url !== null);
    const foundDirs: string[] = [];
    // judge first: a login redirect / login page / WAF page / SPA shell / denied
    // 403 is never a hit regardless of the status match-list. Calibrated soft-404
    // is the same rule. Only a judged hit is subject to the caller's status / size filters.
    const { probed: n, hits: kept } = await discover(targets, {
      proxy: opts.proxy, timeoutMs: opts.timeoutMs, identity: opts.identity, baseline: soft,
      concurrency: input.delayMs && input.delayMs > 0 ? 1 : undefined, delayMs: input.delayMs,
      // judge reads every 3xx as a miss (right for differential probes). For content discovery a
      // 301/302 whose Location is the same path with a trailing slash IS the directory signal —
      // record it as a directory lead, not as a hit (hits stay "content served here").
      onMiss: (m) => {
        if (m.verdict.reason !== "redirect" || maxDepth === 0 || depth >= maxDepth) return;
        const loc = m.response.headers?.location;
        if (!loc) return;
        try {
          const to = new URL(loc, m.url);
          if (to.origin === origin && to.pathname === `${new URL(m.url).pathname}/` && !m.tag!.includes(".")) foundDirs.push(m.tag!);
        } catch { /* relative Location that does not resolve: not a directory signal */ }
      },
      confirm: (h) => {
        if (!shouldMatch(h.response.status, input.matchStatus ?? [])) return false;
        if (filterSizes.has(h.response.bytes)) return false; // explicit --filter-size
        const r = h.response;
        (h as { data?: unknown }).data = { size: r.bytes, words: words_of(r.body), lines: lines_of(r.body), contentType: r.contentType };
        return true;
      },
    });
    probed += n;
    for (const h of kept) {
      const d = h.data as { size: number; words: number; lines: number; contentType: string };
      hits.push({ url: h.url, status: h.response.status, ...d, depth });
      const w = h.tag!;
      if (maxDepth > 0 && depth < maxDepth && [200, 301, 302, 401, 403].includes(h.response.status) && w !== "" && !w.includes(".")) foundDirs.push(w);
    }
    // recursion: discovered dirs become new FUZZ templates
    if (maxDepth > 0 && depth < maxDepth) {
      for (const d of foundDirs.slice(0, 10)) {
        const dirBase = tpl.replace(/FUZZ/g, encodeURIComponent(d)).replace(/\/?$/, "/");
        await scanOne(`${dirBase}FUZZ`, depth + 1);
      }
    }
  };

  await scanOne(base, 0);

  const calibration = { words: calWords, softStatus, softSizes };
  const art = await writeJson(input.outputRoot, "dir_fuzz.json", { probed, hits, calibration });
  return { probed, hits, calibration, artifacts: [art] };
};
