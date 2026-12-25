import { readFile, stat } from "node:fs/promises";
import { spawn } from "node:child_process";
import { join } from "node:path";
import { writeJson } from "../core/artifacts.js";
import { unzipSync, type UnzipFileInfo } from "fflate";

/** Upper bound on a single decompressed .so. Real libapp.so tops out around
 *  60 MB; anything larger is a zip bomb or not a Dart snapshot. */
const MAX_LIB_BYTES = 256 * 1024 * 1024;
/** Upper bound on the input APK itself (read into memory once). */
const MAX_APK_BYTES = 1024 * 1024 * 1024;

/** Flutter app static analysis: unzip the APK, pull libapp.so/libflutter.so,
 *  harvest every API domain / route / key-shaped string from the Dart AOT
 *  snapshot, and fingerprint the Dart SDK version. Deep disassembly is
 *  delegated to an external Dart-snapshot tool when --disassembler is given;
 *  the pure-TS layer stays dependency-free. */

export interface FlutterInput {
  readonly apkOrSo: string;
  readonly outputRoot: string;
  /** blutter's `pp.txt` (Object Pool dump, one `[pp+0xN] String: value` per line). When given,
   *  strings come from the real pool in order — identifiers sit next to their values — and the
   *  output is tagged `object-pool`; without it the printable-runs fallback is tagged `strings-fallback`. */
  readonly ppFile?: string;
}

export interface FlutterFinding {
  readonly kind: "domain" | "route" | "key" | "dart-class" | "version";
  readonly value: string;
  readonly where: string;
  /** For keys: the identifier that named this value (pool neighbour or `name=` form). */
  readonly label?: string;
  /** labeled = an identifier named it; entropy = key-shaped with no name. */
  readonly confidence?: "labeled" | "entropy";
}

export interface FlutterEndpoint { readonly path: string; readonly host?: string }
export interface FlutterSigningHint { readonly header?: string; readonly template?: string; readonly algo?: string }

export interface FlutterResult {
  readonly input: string;
  readonly libappBytes: number;
  readonly dartVersion?: string;
  readonly extraction: "object-pool" | "object-pool-empty" | "strings-fallback";
  readonly poolStrings: number;
  readonly findings: FlutterFinding[];
  readonly endpoints: FlutterEndpoint[];
  readonly signing: FlutterSigningHint;
  readonly counts: Record<string, number>;
  readonly artifacts: { path: string; bytes: number }[];
}

const DOMAIN_RE = /\b(?:https?:\/\/)?(?:[a-z0-9](?:[a-z0-9-]*[a-z0-9])?\.){1,3}(?:com|cn|net|org|io|tv|cc|app|me|cloud|xyz|pro|top|fun|icu)\b(?:\/[a-zA-Z0-9_./-]*)?/g;
const ROUTE_RE = /\/(?:api|app|v\d|rest|officialWebsite|media|vid|mine|user|auth|login|pay|order|buy|vip|checkin)\/[a-zA-Z0-9_/.-]*/g;
const KEY_RE = /(?:interfaceKey|imgKey|signKey|secretKey|appSecret|apiKey|api_key|hmacKey|sign_algorithm)\s*[=:]\s*["']([A-Za-z0-9_-]{8,64})["']/g;
// Dart static string const assignments inside the snapshot: o.key="..."
const STATIC_KEY_RE = /(?:interfaceKey|imgKey|eventSignKey|signKey)\s*=\s*["']([A-Za-z0-9_./+-]{8,80})["']/g;
const JWT_RE = /eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}/g;
const DART_CLASS_RE = /package:([a-z0-9_]+)\/([a-zA-Z0-9_/.]+\.dart)/g;
const VERSION_RE = /Dart version:\s*([\d.]+)|dart-lang[/\\]sdk@v?([\d.]+)/;

/** blutter pp.txt: `[pp+0xOFFSET] String: value` — one pool object per line, in pool order. */
const PP_STRING_RE = /^\[pp\+0x[0-9a-f]+\] String: (.*)$/;
export const parsePoolStrings = (ppText: string): string[] => {
  const out: string[] = [];
  for (const line of ppText.split(/\r?\n/)) { const m = PP_STRING_RE.exec(line); if (m) out.push(m[1]!); }
  return out;
};

const KEY_NAMES = /^(?:interfaceKey|imgKey|signKey|secretKey|appSecret|apiKey|api_key|hmacKey|eventSignKey|signKey)$/i;
const SIGN_TEMPLATE_RE = /\{(?:ts|timestamp)\}.*\{sign\}|\{sign\}.*\{(?:nonce|ts|timestamp)\}/;
const SIGN_HEADER_RE = /^(?:x-[a-z-]*sign|x-api-key|x-sign|x-signature|sign|signature|authorization)$/i;
const SIGN_ALGO_RE = /^(?:sha1|sha256|md5|hmac-sha1|hmac-sha256|HmacSHA1|HmacSHA256)$/i;
const ENDPOINT_RE = /^\/(?:api|app|v\d|rest|officialWebsite|media|vid|mine|user|auth|login|pay|order|buy|vip|checkin|h5)\/[a-zA-Z0-9_/.-]*$/;
const isMask = (v: string): boolean => /^(ff|3f|00|7f)/i.test(v) && /^(.)\1*$|^\w$/.test(v.slice(0, 2)) && new Set(v.slice(0, 4).split("")).size === 1;

const printableRuns = (buf: Buffer, minLen: number, cap: number): string[] => {
  const out: string[] = [];
  let start = -1;
  for (let i = 0; i <= buf.length && out.length < cap; i++) {
    const b = i < buf.length ? buf[i]! : 0;
    const printable = b >= 0x20 && b < 0x7f;
    if (printable && start < 0) start = i;
    else if (!printable && start >= 0) {
      if (i - start >= minLen) out.push(buf.toString("latin1", start, i));
      start = -1;
    }
  }
  return out;
};

export const analyzeFlutter = async (input: FlutterInput): Promise<FlutterResult> => {
  // Size gate applies to EVERY input (apk / so / no extension): the file is
  // attacker-suppliable and is read whole into memory.
  const st = await stat(input.apkOrSo);
  if (st.size > MAX_APK_BYTES) throw new Error(`input too large (${st.size} bytes > ${MAX_APK_BYTES})`);
  const raw = await readFile(input.apkOrSo);
  const cap = 400_000;
  let libapp: Buffer | null = null;
  let libflutter: Buffer | null = null;
  if (raw[0] === 0x50 && raw[1] === 0x4b) {
    // APK (zip): pull arm64 libapp/libflutter, fall back to first arch found.
    // The filter sees the declared uncompressed size before inflation, so a
    // bomb entry is rejected without ever being decompressed.
    const want = (f: UnzipFileInfo): boolean => /^lib\/[^/]+\/(libapp|libflutter)\.so$/.test(f.name) && f.originalSize <= MAX_LIB_BYTES;
    const files = unzipSync(raw, { filter: want });
    const entries = Object.entries(files);
    const pick = (name: string): Buffer | null => {
      const hits = entries.filter(([p]) => p.endsWith(`/${name}.so`));
      hits.sort((a, b) => (a[0].includes("arm64") ? -1 : 1) - (b[0].includes("arm64") ? -1 : 1));
      return hits[0] ? Buffer.from(hits[0][1]) : null;
    };
    libapp = pick("libapp");
    libflutter = pick("libflutter");
  } else {
    libapp = raw;
  }
  if (!libapp) throw new Error("no libapp.so found in input");

  // String source: the real object pool when a blutter dump is given, else printable runs.
  let extraction: FlutterResult["extraction"] = "strings-fallback";
  let strings: string[] = printableRuns(libapp, 6, cap);
  if (input.ppFile) {
    const pp = await readFile(input.ppFile, "utf8");
    strings = parsePoolStrings(pp);
    extraction = strings.length ? "object-pool" : "object-pool-empty";
    if (!strings.length) strings = printableRuns(libapp, 6, cap);
  }
  const joined = strings.join("\n");
  const findings: FlutterFinding[] = [];
  const seen = new Set<string>();
  const push = (kind: FlutterFinding["kind"], value: string, where: string, extra?: Pick<FlutterFinding, "label" | "confidence">): void => {
    const k = `${kind}:${value}`;
    if (seen.has(k) || value.length > 200) return;
    seen.add(k);
    findings.push({ kind, value, where, ...(extra ?? {}) });
  };

  for (const m of joined.matchAll(DOMAIN_RE)) {
    const v = m[0];
    if (/w3\.org|schema\.org|example\.|invalid|localhost|gnu\.org/i.test(v)) continue;
    push("domain", v, "libapp");
  }
  for (const m of joined.matchAll(ROUTE_RE)) push("route", m[0], "libapp");
  for (const m of joined.matchAll(STATIC_KEY_RE)) push("key", `${m[1]}`, `libapp:${m[0].slice(0, 30)}`, { label: m[0]?.split("=")[0]?.trim(), confidence: "labeled" });
  for (const m of joined.matchAll(KEY_RE)) push("key", m[1] ?? "", `libapp:${(m[0] ?? "").slice(0, 30)}`, { label: (m[0] ?? "").split(/[=:]/)[0]?.trim(), confidence: "labeled" });
  for (const m of joined.matchAll(JWT_RE)) push("key", `${m[0].slice(0, 40)}…`, "libapp:jwt");
  const classes = new Set<string>();
  for (const m of joined.matchAll(DART_CLASS_RE)) classes.add(`${m[1]}/${m[2]}`);
  for (const c of [...classes].slice(0, 400)) push("dart-class", c, "libapp");
  const ver = VERSION_RE.exec(libflutter ? printableRuns(libflutter, 8, 50_000).join("\n") : "") ?? VERSION_RE.exec(joined);
  if (ver) {
    const version = ver[1] ?? ver[2] ?? "";
    if (version) { push("version", version, "libflutter"); }
  }
  // Key-shaped values: a pool neighbour that is a key NAME labels the value
  // (confidence labeled); a bare hex32 / mixed secret with no name is entropy.
  // Mask constants (ffff…, 0000…) are never keys.
  for (let i = 0; i < strings.length; i++) {
    const cur = strings[i]!;
    const prev = strings[i - 1] ?? "";
    const keyShaped = (v: string): boolean => v.length >= 16 && v.length <= 64 && /^[A-Za-z0-9_.+/=-]+$/.test(v) && /[A-Z0-9]/.test(v) && /[a-z0-9]/.test(v);
    if (/^[0-9a-f]{32}$/i.test(cur) && !isMask(cur) && keyShaped(cur)) push("key", cur, `libapp:hex32@${prev.slice(0, 16)}`, KEY_NAMES.test(prev) ? { label: prev, confidence: "labeled" } : { confidence: "entropy" });
    else if (keyShaped(cur) && KEY_NAMES.test(prev)) push("key", cur, `libapp:${prev}`, { label: prev, confidence: "labeled" });
  }

  // Endpoints paired with the nearest preceding host in pool order.
  const endpoints: FlutterEndpoint[] = [];
  let lastHost = "";
  const seenEp = new Set<string>();
  for (const cur of strings) {
    if (/^https?:\/\/[a-z0-9.-]+/i.test(cur)) { lastHost = cur.replace(/\/$/, ""); continue; }
    if (ENDPOINT_RE.test(cur) && !seenEp.has(cur)) { seenEp.add(cur); endpoints.push({ path: cur, ...(lastHost ? { host: lastHost } : {}) }); }
  }
  // Signing hints: the header name / value template / algo sit together in the pool.
  const signing: { header?: string; template?: string; algo?: string } = {};
  for (let i = 0; i < strings.length; i++) {
    const cur = strings[i]!;
    if (SIGN_TEMPLATE_RE.test(cur)) { signing.template = cur; for (let j = i - 1; j >= Math.max(0, i - 4); j--) if (SIGN_HEADER_RE.test(strings[j]!)) { signing.header = strings[j]!; break; } }
    if (SIGN_ALGO_RE.test(cur) && !signing.algo) signing.algo = cur.toLowerCase().replace("hmac", "hmac-");  }

  const counts: Record<string, number> = {};
  for (const f of findings) counts[f.kind] = (counts[f.kind] ?? 0) + 1;

  const dartVersion = ver?.[1] ?? ver?.[2];
  const artifact = await writeJson(input.outputRoot, "flutter.json", { input: input.apkOrSo, libappBytes: libapp.length, dartVersion, extraction, poolStrings: strings.length, findings, endpoints, signing, counts });
  return { input: input.apkOrSo, libappBytes: libapp.length, dartVersion, extraction, poolStrings: strings.length, findings, endpoints, signing, counts, artifacts: [artifact] };
};
