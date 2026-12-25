import { request, type FetchResult } from "../core/http.js";
import { writeArtifact, writeJson, artifactPath, ensureDir } from "../core/artifacts.js";
import { createDecipheriv } from "node:crypto";
import { writeFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { throttledMap } from "../core/rateLimit.js";

/** HLS capability-chain extractor: given a signed m3u8 gateway, pulls the
 *  playlist, every EXT-X-KEY in force, the optional EXT-X-MAP init section
 *  and the segments, then decrypts them (TS 0x47 sync verified; fMP4 box
 *  header verified) — proving the whole path from API answer to playable
 *  file. Also probes whether the gateway signs ARBITRARY paths (capability-
 *  URL discipline check) and whether segments are per-segment signed
 *  (unforgeable) or unsigned (guessable → whole-library dump).
 *
 *  Playlist semantics follow RFC 8216: segment/key URIs may be relative to
 *  the playlist URL; a KEY tag applies to every segment AFTER it until the
 *  next KEY tag (rotation); when a KEY tag carries no IV, the IV is the
 *  segment's media sequence number (big-endian 128-bit). Only METHOD=AES-128
 *  with KEYFORMAT identity (or absent) is decrypted; SAMPLE-AES / FairPlay /
 *  Widevine key formats are reported, never silently mis-handled. */

export interface HlsChainInput {
  /** Gateway URL template with {PATH} (URL-encoded m3u8 path), or "none"
   *  when playlistPathOrUrl is a full URL. */
  readonly gatewayTemplate: string;
  /** The m3u8 path (server-issued capability) or a full URL when the playlist
   *  is directly reachable. */
  readonly playlistPathOrUrl: string;
  /** Fallback key endpoint base (absolute, or template with {PATH}); the
   *  EXT-X-KEY URI resolved against the playlist wins when present. */
  readonly keyUrl: string;
  readonly outputRoot: string;
  readonly token?: string;
  readonly headers?: Record<string, string>;
  readonly proxy?: string;
  readonly timeoutMs?: number;
  /** Download + decrypt at most N segments (default 2, proof-level). */
  readonly maxSegments?: number;
  /** Download EVERY segment (≤3 concurrent; existing files are skipped — resumable). */
  readonly all?: boolean;
  /** Also test whether the gateway signs arbitrary paths. */
  readonly probeArbitrary?: boolean;
}

export interface HlsSegmentResult {
  readonly index: number;
  readonly url: string;
  readonly status: number;
  readonly bytes: number;
  readonly syncOk: boolean;
  /** Which EXT-X-KEY (0-based, in playlist order) governed this segment. */
  readonly keyIndex?: number;
  /** true when the file already existed from a previous run (no download). */
  readonly resumed?: boolean;
  readonly note?: string;
}

export interface HlsKeyInfo {
  readonly index: number;
  readonly uri: string;
  readonly method: string;
  readonly keyFormat: string;
  readonly ivHex: string;
  readonly ivSource: "tag" | "sequence" | "zero";
  readonly status: number;
  readonly keyBytes: number;
}

export interface HlsChainResult {
  readonly playlistUrl: string;
  readonly playlistStatus: number;
  /** "ts" or "fmp4" (an EXT-X-MAP is present). */
  readonly container: "ts" | "fmp4";
  readonly segments: number;
  readonly durationSec: number;
  /** Key in force for the FIRST segment (kept for compatibility); `keys` lists every rotation. */
  readonly encryption: { method: string; keyFormat: string; ivHex: string; ivSource: "tag" | "sequence" | "zero" } | null;
  readonly keys: HlsKeyInfo[];
  readonly keyCount: number;
  readonly keyBytes: number;
  readonly keyStatus: number;
  readonly init: { status: number; bytes: number; encrypted: boolean } | null;
  readonly decrypted: HlsSegmentResult[];
  readonly arbitraryPathSigned: boolean | null;
  readonly segmentUrlSigned: boolean | null;
  readonly artifacts: { path: string; bytes: number }[];
}

const ATTR_RE = /([A-Z0-9-]+)=("(?:[^"]*)"|[^,]*)/g;

const parseAttrs = (tag: string): Record<string, string> => {
  const out: Record<string, string> = {};
  for (const m of tag.slice(tag.indexOf(":") + 1).matchAll(ATTR_RE)) {
    const v = (m[2] ?? "").trim();
    out[m[1]!] = v.startsWith('"') && v.endsWith('"') ? v.slice(1, -1) : v;
  }
  return out;
};

const resolveUri = (ref: string, base: string): string => {
  try { return new URL(ref, base).href; } catch { return ref; }
};

const get = async (url: string, input: HlsChainInput, raw: boolean): Promise<{ status: number; body: string; buf: Buffer; complete: boolean }> => {
  const headers: Record<string, string> = { ...(input.headers ?? {}) };
  if (input.token) headers.authorization = input.token;
  const r: FetchResult = await request(url, { mode: "fetch", headers, proxy: input.proxy, timeoutMs: input.timeoutMs ?? 20_000, maxBytes: 64 * 1024 * 1024, raw });
  // raw mode: rawBuffer is authoritative, never rebuild binary from a decoded string.
  return { status: r.status, body: r.body, buf: raw ? (r.rawBuffer ?? Buffer.alloc(0)) : Buffer.from(r.body, "utf8"), complete: r.complete === true };
};

const seqIv = (seq: number): Buffer => {
  const iv = Buffer.alloc(16);
  iv.writeBigUInt64BE(BigInt(Math.max(0, seq)), 8);
  return iv;
};

/** Decrypt one segment. TS is verified by 0x47 sync bytes; fMP4 by a sane box size + type. */
const decryptSegment = (key: Buffer, iv: Buffer, data: Buffer, container: "ts" | "fmp4"): { out: Buffer; ok: boolean } | null => {
  try {
    const d = createDecipheriv("aes-128-cbc", key, iv);
    const out = Buffer.concat([d.update(data), d.final()]);
    const ok = container === "ts" ? out.length >= 189 && out[0] === 0x47 && out[188] === 0x47 : out.length >= 12 && out.readUInt32BE(0) >= 8 && /^[a-z0-9]{4}$/i.test(out.toString("latin1", 4, 8));
    return { out, ok };
  } catch { return null; }
};

export const extractHlsChain = async (input: HlsChainInput): Promise<HlsChainResult> => {
  const gateway = input.gatewayTemplate === "none" ? null : input.gatewayTemplate;
  const isDirect = input.playlistPathOrUrl.startsWith("http");
  const plUrl = isDirect ? input.playlistPathOrUrl : gateway!.replaceAll("{PATH}", encodeURIComponent(input.playlistPathOrUrl));
  const pl = await get(plUrl, input, false);
  if (pl.status !== 200 || !/#EXTM3U/.test(pl.body)) throw new Error(`playlist fetch ${pl.status}${/#EXTM3U/.test(pl.body) ? "" : " (not a playlist)"}`);

  // Base for relative URIs. Through a gateway the whole capability path is
  // one percent-encoded segment; the server decodes it, so the playlist's
  // logical location is the DECODED path. Best-effort for query-style gateways.
  let relBase = plUrl;
  if (!isDirect) {
    const prefix = gateway!.slice(0, Math.max(0, gateway!.indexOf("{PATH}")));
    const dir = input.playlistPathOrUrl.slice(0, input.playlistPathOrUrl.lastIndexOf("/") + 1);
    try { relBase = new URL(prefix + dir, plUrl).href; } catch { relBase = plUrl; }
  }

  // Parse: media sequence, segments (with the key index in force), key tags, init map.
  let mediaSequence = 0;
  const segLines: { uri: string; seq: number; keyIndex: number }[] = [];
  const durations: number[] = [];
  const keyTags: { attrs: Record<string, string> }[] = [];
  let initUri: string | null = null;
  let pendingSeq = -1;
  let keyIndex = -1;
  for (const raw of pl.body.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("#EXT-X-MEDIA-SEQUENCE:")) { mediaSequence = Number(line.split(":")[1]) || 0; continue; }
    if (line.startsWith("#EXT-X-MAP:")) { initUri = parseAttrs(line).URI ?? null; continue; }
    if (line.startsWith("#EXT-X-KEY:")) { keyTags.push({ attrs: parseAttrs(line) }); keyIndex = keyTags.length - 1; continue; }
    if (line.startsWith("#EXTINF:")) { durations.push(Number(/#EXTINF:([\d.]+)/.exec(line)?.[1] ?? 0)); pendingSeq = mediaSequence + segLines.length; continue; }
    if (line.startsWith("#")) continue;
    segLines.push({ uri: resolveUri(line, relBase), seq: pendingSeq >= 0 ? pendingSeq : mediaSequence + segLines.length, keyIndex });
  }
  if (segLines.length === 0) throw new Error("playlist has no segments");
  const container: "ts" | "fmp4" = initUri !== null ? "fmp4" : "ts";

  await ensureDir(input.outputRoot);
  await writeFile(artifactPath(input.outputRoot, "playlist.m3u8"), pl.body);

  // Fetch every key tag (rotation). Only AES-128/identity keys are fetched and usable.
  const keys: (HlsKeyInfo & { buf: Buffer | null })[] = [];
  for (let i = 0; i < keyTags.length; i++) {
    const attrs = keyTags[i]!.attrs;
    const method = attrs.METHOD ?? "NONE";
    const keyFormat = attrs.KEYFORMAT ?? "identity";
    const tagIv = attrs.IV ? attrs.IV.replace(/^0x/i, "").padStart(32, "0") : null;
    const info = { index: i, uri: "", method, keyFormat, ivHex: tagIv ?? "", ivSource: (tagIv ? "tag" : method === "AES-128" ? "sequence" : "zero") as HlsKeyInfo["ivSource"], status: 0, keyBytes: 0, buf: null as Buffer | null };
    if (method === "AES-128" && (keyFormat === "identity" || keyFormat === "")) {
      const keyRef = attrs.URI || input.keyUrl;
      const keyUri = keyRef.includes("{PATH}") ? keyRef.replaceAll("{PATH}", encodeURIComponent(attrs.URI ?? "")) : (attrs.URI ? resolveUri(attrs.URI, relBase) : keyRef);
      info.uri = keyUri;
      const kr = await get(keyUri, input, true);
      info.status = kr.status;
      // A 16-byte body is the only acceptable AES-128 key; anything else (404 HTML, JSON error) is NOT a key.
      if (kr.status === 200 && kr.buf.length === 16) { info.buf = kr.buf; info.keyBytes = 16; }
    }
    keys.push(info);
  }
  const keyFor = (ki: number) => (ki >= 0 ? keys[ki] : undefined);

  // Init section (fMP4): decrypted with the key in force at the MAP's position (= key 0 unless a KEY precedes the MAP, which the spec forbids).
  let init: HlsChainResult["init"] = null;
  if (initUri) {
    const initUrl = resolveUri(initUri, relBase);
    const ir = await get(initUrl, input, true);
    const k0 = keyFor(0);
    let buf = ir.buf;
    let encrypted = false;
    if (ir.status === 200 && k0?.buf && k0.method === "AES-128") {
      const iv = k0.ivSource === "tag" ? Buffer.from(k0.ivHex, "hex") : Buffer.alloc(16); // init IV: tag, else zero per spec
      const dec = decryptSegment(k0.buf, iv, ir.buf, "fmp4");
      if (dec) { buf = dec.out; encrypted = true; }
    }
    await writeFile(artifactPath(input.outputRoot, "init.mp4"), buf);
    init = { status: ir.status, bytes: buf.length, encrypted };
  }

  // Segments: proof-level (first N) or all (≤3 concurrent, resumable).
  const ext = container === "ts" ? "ts" : "m4s";
  const cap = input.all ? segLines.length : Math.min(input.maxSegments ?? 2, segLines.length);
  const decrypted: HlsSegmentResult[] = new Array(cap);
  const one = async (i: number): Promise<void> => {
    const seg = segLines[i]!;
    const file = artifactPath(input.outputRoot, `seg${i}.${ext}`);
    const existing = await stat(file).then((s) => (s.isFile() && s.size > 0 ? s.size : 0)).catch(() => 0);
    if (existing > 0 && input.all) { decrypted[i] = { index: i, url: seg.uri, status: 0, bytes: existing, syncOk: true, keyIndex: seg.keyIndex >= 0 ? seg.keyIndex : undefined, resumed: true }; return; }
    const k = keyFor(seg.keyIndex);
    if (!k?.buf) {
      const note = !k || k.method === "NONE" ? "unencrypted playlist" : `unsupported key format ${k.method}/${k.keyFormat}`;
      if (!k || k.method === "NONE") {
        const sr = await get(seg.uri, input, true);
        await writeFile(file, sr.buf);
        decrypted[i] = { index: i, url: seg.uri, status: sr.status, bytes: sr.buf.length, syncOk: sr.status === 200 && sr.complete, note };
        return;
      }
      decrypted[i] = { index: i, url: seg.uri, status: 0, bytes: 0, syncOk: false, keyIndex: seg.keyIndex, note };
      return;
    }
    const sr = await get(seg.uri, input, true);
    if (sr.status !== 200 || !sr.complete) { decrypted[i] = { index: i, url: seg.uri, status: sr.status, bytes: sr.buf.length, syncOk: false, keyIndex: seg.keyIndex, note: sr.complete ? "segment fetch failed" : "segment truncated by maxBytes" }; return; }
    const iv = k.ivSource === "tag" ? Buffer.from(k.ivHex, "hex") : k.ivSource === "sequence" ? seqIv(seg.seq) : Buffer.alloc(16);
    const dec = decryptSegment(k.buf, iv, sr.buf, container);
    if (!dec) { decrypted[i] = { index: i, url: seg.uri, status: sr.status, bytes: sr.buf.length, syncOk: false, keyIndex: seg.keyIndex, note: "decrypt failed (padding)" }; return; }
    await writeFile(file, dec.out);
    decrypted[i] = { index: i, url: seg.uri, status: sr.status, bytes: dec.out.length, syncOk: dec.ok, keyIndex: seg.keyIndex, note: dec.ok ? undefined : container === "ts" ? "decrypted but 0x47 sync bytes missing" : "decrypted but no sane box header" };
  };
  if (input.all) await throttledMap(segLines.slice(0, cap).map((_, i) => () => one(i)), { concurrency: 3 });
  else for (let i = 0; i < cap; i++) await one(i);

  // Concat list for `ffmpeg -f concat -safe 0 -i concat.txt -c copy out.mp4`.
  const concat = decrypted.map((d) => `file '${join(input.outputRoot, `seg${d.index}.${ext}`)}'`).join("\n");
  await writeFile(artifactPath(input.outputRoot, "concat.txt"), (initUri ? `file '${join(input.outputRoot, "init.mp4")}'\n` : "") + concat + "\n");

  // Gateway discipline: does it sign an arbitrary (bogus) path with content?
  let arbitraryPathSigned: boolean | null = null;
  if (input.probeArbitrary !== false && gateway?.includes("{PATH}")) {
    const bogus = await get(gateway.replaceAll("{PATH}", encodeURIComponent(`probe-${Date.now()}/x.m3u8`)), input, false);
    if (bogus.status === 200 && /#EXTM3U[\s\S]*#EXTINF/.test(bogus.body)) arbitraryPathSigned = true;
    else if (bogus.status > 0) arbitraryPathSigned = false;
  }
  // Segment signature: strip query and refetch.
  let segmentUrlSigned: boolean | null = null;
  if (segLines[0]!.uri.includes("?")) {
    const bare = segLines[0]!.uri.split("?")[0]!;
    const sr = await get(bare, input, true);
    segmentUrlSigned = !(sr.status === 200 && sr.buf.length > 1000);
  }

  const firstKey = keys[0];
  const encryption = firstKey ? { method: firstKey.method, keyFormat: firstKey.keyFormat, ivHex: firstKey.ivHex, ivSource: firstKey.ivSource } : null;
  const keyInfos: HlsKeyInfo[] = keys.map(({ buf: _b, ...rest }) => rest);
  const durationSec = Number(durations.reduce((p, c) => p + c, 0).toFixed(1));
  const result: HlsChainResult = {
    playlistUrl: plUrl, playlistStatus: pl.status, container,
    segments: segLines.length, durationSec,
    encryption, keys: keyInfos, keyCount: keys.length,
    keyBytes: firstKey?.keyBytes ?? 0, keyStatus: firstKey?.status ?? 0,
    init, decrypted, arbitraryPathSigned, segmentUrlSigned,
    artifacts: [],
  };
  const artifact = await writeJson(input.outputRoot, "hls_chain.json", { ...result, concat: join(input.outputRoot, "concat.txt") });
  return { ...result, artifacts: [artifact] };
};
