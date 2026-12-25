import { readFile } from "node:fs/promises";
import { createHash, createDecipheriv } from "node:crypto";
import { isAbsolute } from "node:path";
import { writeJson } from "../core/artifacts.js";

/** Encrypted-response envelope breaker for app/web fronts whose bundle embeds
 *  the cipher. Locates AES key material in harvested bundles (static class
 *  fields, obfuscated const pools), reconstructs the exact key/iv derivation,
 *  and decrypts captured API envelopes so every endpoint answer becomes
 *  readable. This module owns the ONE canonical implementation of the
 *  "interface key + 12-byte salt prefix" dual-SHA256 split derivation; app-api
 *  and device-login import `unwrapEnvelope` from here so the three consumers
 *  cannot drift. */

export interface EnvelopeInput {
  /** API response (or ABSOLUTE path to a file with one) shaped
   *  {"code":…,"data":"<cipher b64>"}. */
  readonly response: string;
  readonly outputRoot: string;
  /** Candidate interface keys harvested from bundles; each is tried. */
  readonly keys: readonly string[];
  /** Optional custom deriver (aes-256-cbc, 12-byte salt prefix). */
  readonly deriver?: (key: string, cipher: Buffer) => { key: Buffer; iv: Buffer };
  /** Restrict to named built-in schemes; default = all. */
  readonly schemes?: readonly string[];
}

export interface EnvelopeResult {
  readonly cracked: boolean;
  readonly keyUsed?: string;
  readonly scheme: string;
  readonly plaintextPrefix?: string;
  readonly parsed?: unknown;
  readonly tried: { key: string; ok: boolean; note: string }[];
  readonly artifacts: { path: string; bytes: number }[];
}

const sha = (b: Buffer): Buffer => createHash("sha256").update(b).digest();

/** k || salt12 → i; l=sha(i)[8:24]; m=l||i[:half]; g=i[half:]||l;
 *  key=sha(m)[0:8]||sha(g)[8:24]||sha(m)[24:]; iv=sha(g)[0:4]||sha(m)[12:20]||sha(g)[28:] */
export const dualShaSplit = (key: string, cipher: Buffer): { key: Buffer; iv: Buffer } => {
  const k = Buffer.from(key, "utf8");
  if (cipher.length < 16) throw new Error("ciphertext too short");
  const i = Buffer.concat([k, cipher.subarray(0, 12)]);
  const half = i.length >> 1;
  const l = sha(i).subarray(8, 24);
  const m = Buffer.concat([l, i.subarray(0, half)]);
  const g = Buffer.concat([i.subarray(half), l]);
  return {
    key: Buffer.concat([sha(m).subarray(0, 8), sha(g).subarray(8, 24), sha(m).subarray(24)]),
    iv: Buffer.concat([sha(g).subarray(0, 4), sha(m).subarray(12, 20), sha(g).subarray(28)]),
  };
};

/** Decrypt one base64 envelope body with the dual-SHA256 split scheme.
 *  Returns {text, json} (the literal "nil" plaintext maps json to null), or
 *  undefined when the body is not an envelope / the key is wrong. */
export const unwrapEnvelope = (key: string, b64: string): { text: string; json: unknown } | undefined => {
  try {
    const cipher = Buffer.from(b64.trim(), "base64");
    const { key: k, iv } = dualShaSplit(key, cipher);
    const d = createDecipheriv("aes-256-cbc", k, iv);
    const text = Buffer.concat([d.update(cipher.subarray(12)), d.final()]).toString("utf8");
    let json: unknown;
    try { json = text === "nil" ? null : JSON.parse(text); } catch { json = undefined; }
    return { text, json };
  } catch { return undefined; }
};

/** If `body` is a {"data":"<b64>"} envelope, return its decrypted plaintext;
 *  otherwise return the body unchanged. */
export const unwrapEnvelopeBody = (body: string, key: string | undefined): string => {
  if (!key) return body;
  try {
    const doc = JSON.parse(body) as { data?: unknown };
    if (typeof doc.data !== "string" || doc.data.length < 24) return body;
    return unwrapEnvelope(key, doc.data)?.text ?? body;
  } catch { return body; }
};

/** Absolute path → file contents; anything else is treated as inline JSON.
 *  Only an absolute path is read, so a JSON document can never be mistaken
 *  for a filename; a missing absolute path surfaces as ENOENT, not silently
 *  re-parsed as JSON. */
const loadResponse = async (response: string): Promise<string> => {
  if (isAbsolute(response)) return readFile(response, "utf8");
  return response;
};

/** Built-in derivation schemes. Each says how the secret becomes the AES key/IV and where
 *  the ciphertext starts. `dual-sha256-split` is the one seen in Flutter fronts whose bundle
 *  ships an interfaceKey; the others are the common shapes (raw key, md5(key) twice, sha256
 *  key + prefixed IV, AES-128-ECB). */
export interface DeriverSpec {
  readonly name: string;
  readonly derive: (secret: string, cipher: Buffer) => { key: Buffer; iv?: Buffer; algo: string; offset: number };
}
const md5 = (v: string | Buffer): Buffer => createHash("md5").update(v).digest();
export const ENVELOPE_SCHEMES: readonly DeriverSpec[] = [
  { name: "dual-sha256-split", derive: (secret, cipher) => { const { key, iv } = dualShaSplit(secret, cipher); return { key, iv, algo: "aes-256-cbc", offset: 12 }; } },
  { name: "raw-key", derive: (secret, cipher) => ({ key: Buffer.from(secret.padEnd(32, "\0").slice(0, 32), "utf8"), iv: cipher.subarray(0, 16), algo: "aes-256-cbc", offset: 16 }) },
  { name: "md5-key-iv", derive: (secret) => ({ key: md5(secret), iv: md5(md5(secret).toString("hex")), algo: "aes-128-cbc", offset: 0 }) },
  { name: "sha256-key-iv-prefix", derive: (secret, cipher) => ({ key: createHash("sha256").update(secret).digest(), iv: cipher.subarray(0, 16), algo: "aes-256-cbc", offset: 16 }) },
  { name: "aes-128-ecb", derive: (secret) => ({ key: md5(secret), algo: "aes-128-ecb", offset: 0 }) },
  { name: "aes-256-ecb", derive: (secret) => ({ key: createHash("sha256").update(secret).digest(), algo: "aes-256-ecb", offset: 0 }) },
];

const tryDeriver = (spec: DeriverSpec, secret: string, cipher: Buffer): string => {
  const { key, iv, algo, offset } = spec.derive(secret, cipher);
  const body = cipher.subarray(offset);
  // ECB takes no IV — Node requires an explicit null (a 2-arg call is rejected); hence the cast.
  const d = createDecipheriv(algo, key, (iv ?? null) as Buffer);
  return Buffer.concat([d.update(body), d.final()]).toString("utf8");
};

export const crackEnvelope = async (input: EnvelopeInput): Promise<EnvelopeResult> => {
  const raw = await loadResponse(input.response);
  let doc: { code?: number; data?: string };
  try { doc = JSON.parse(raw) as typeof doc; } catch { throw new Error("input is not an envelope document"); }
  if (typeof doc.data !== "string" || doc.data.length === 0) throw new Error("envelope has no data field");
  const cipher = Buffer.from(doc.data.trim(), "base64");
  const tried: EnvelopeResult["tried"] = [];
  let cracked = false;
  let keyUsed: string | undefined;
  let plaintext: string | undefined;
  let parsed: unknown;
  let schemeUsed: string | undefined;
  const specs: readonly DeriverSpec[] = input.deriver ? [{ name: "custom", derive: (k, c) => { const { key, iv } = input.deriver!(k, c); return { key, iv, algo: "aes-256-cbc", offset: 12 }; } }] : (input.schemes ? ENVELOPE_SCHEMES.filter((x) => input.schemes!.includes(x.name)) : ENVELOPE_SCHEMES);
  for (const key of input.keys) {
    for (const spec of specs) {
      try {
        const out = tryDeriver(spec, key, cipher);
        // A padding-valid decrypt of the wrong key yields garbage: require printable-dominant text.
        const printable = [...out.slice(0, 256)].filter((ch) => ch === "\n" || ch === "\t" || (ch >= " " && ch <= "~")).length / Math.max(1, Math.min(256, out.length));
        if (printable < 0.9) { tried.push({ key, ok: false, note: `${spec.name}: padding ok but not text` }); continue; }
        tried.push({ key, ok: true, note: `${spec.name} ok, ${out.length} chars` });
        cracked = true; keyUsed = key; plaintext = out; schemeUsed = spec.name;
        try { parsed = out === "nil" ? null : JSON.parse(out); } catch { parsed = undefined; }
        break;
      } catch (e) { tried.push({ key, ok: false, note: `${spec.name}: ${(e as Error).message.slice(0, 40)}` }); }
    }
    if (cracked) break;
  }
  const artifact = await writeJson(input.outputRoot, "envelope.json", { cracked, keyUsed, scheme: schemeUsed ?? "none", parsed, tried });
  return {
    cracked, keyUsed,
    scheme: schemeUsed ?? "none",
    plaintextPrefix: plaintext?.slice(0, 200),
    parsed, tried, artifacts: [artifact],
  };
};

/** Bundle key harvester: static class-field assignments and hex/base64ish
 *  constants sitting near sign/secret identifiers inside harvested JS. */
export const harvestBundleKeys = (bundleText: string): { keys: string[]; urls: string[] } => {
  const keys = new Set<string>();
  for (const m of bundleText.matchAll(/(?:interfaceKey|imgKey|signKey|secretKey|appSecret|apiKey)["']?\s*[=:]\s*["']([A-Za-z0-9_-]{8,64})["']/g)) keys.add(m[1] ?? "");
  for (const m of bundleText.matchAll(/["']([0-9a-f]{32})["']/g)) keys.add(m[1] ?? "");
  const urls = [...new Set([...bundleText.matchAll(/https?:\/\/[a-z0-9.-]+\.[a-z]{2,}[^"'\s)]*/g)].map((m) => m[0]))].slice(0, 60);
  return { keys: [...keys].filter(Boolean), urls };
};
