import { fetchUrl } from "../adapters/http.js";
import { writeArtifact, artifactPath, ensureDir } from "../adapters/artifacts.js";
import { createDecipheriv } from "node:crypto";
import { writeFile } from "node:fs/promises";

/** HLS capability-chain extractor: given a signed m3u8 gateway, pulls the
 *  playlist, the AES-128 key endpoint, and every segment, then decrypts the
 *  segments into plain TS (0x47 sync verified) — proving the whole path from
 *  API answer to playable file. Also probes whether the gateway signs ARBITRARY
 *  paths (capability-URL discipline check) and whether segments are
 *  per-segment signed (unforgeable) or unsigned (guessable → whole-library
 *  dump).
 *
 *  Playlist semantics follow RFC 8216: segment/key URIs may be relative to the
 *  playlist URL; when the EXT-X-KEY tag carries no IV, the IV is the segment's
 *  media sequence number (big-endian 128-bit). Only METHOD=AES-128 with
 *  KEYFORMAT identity (or absent) is decrypted; SAMPLE-AES / FairPlay /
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
  /** Also test whether the gateway signs arbitrary paths. */
  readonly probeArbitrary?: boolean;
}

export interface HlsSegmentResult {
  readonly index: number;
  readonly url: string;
  readonly status: number;
  readonly bytes: number;
  readonly syncOk: boolean;
  readonly note?: string;
}

export interface HlsChainResult {
  readonly playlistUrl: string;
  readonly playlistStatus: number;
  readonly segments: number;
  readonly durationSec: number;
  readonly encryption: { method: string; keyFormat: string; ivHex: string; ivSource: "tag" | "sequence" | "zero" } | null;
  readonly keyBytes: number;
  readonly keyStatus: number;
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
  const r = await fetchUrl(url, { headers, maxAttempts: 1, redirect: "manual", proxy: input.proxy, timeoutMs: input.timeoutMs ?? 20_000, maxBytes: 64 * 1024 * 1024, raw });
  // raw mode: rawBuffer is authoritative, never rebuild binary from a decoded string.
  return { status: r.status, body: r.body, buf: raw ? (r.rawBuffer ?? Buffer.alloc(0)) : Buffer.from(r.body, "utf8"), complete: r.complete === true };
};

const seqIv = (seq: number): Buffer => {
  const iv = Buffer.alloc(16);
  iv.writeBigUInt64BE(BigInt(Math.max(0, seq)), 8);
  return iv;
};

export const extractHlsChain = async (input: HlsChainInput): Promise<HlsChainResult> => {
  const gateway = input.gatewayTemplate === "none" ? null : input.gatewayTemplate;
  const isDirect = input.playlistPathOrUrl.startsWith("http");
  const plUrl = isDirect ? input.playlistPathOrUrl : gateway!.replaceAll("{PATH}", encodeURIComponent(input.playlistPathOrUrl));
  const pl = await get(plUrl, input, false);
  if (pl.status !== 200 || !/#EXTM3U/.test(pl.body)) throw new Error(`playlist fetch ${pl.status}${/#EXTM3U/.test(pl.body) ? "" : " (not a playlist)"}`);

  // Base for relative URIs. Through a gateway the whole capability path is
  // one percent-encoded segment; the server decodes it, so the playlist's
  // logical location is the DECODED path — resolving "seg0.ts" against the
  // encoded URL would land one directory too high. Direct URLs are already
  // logical. Best-effort: a query-style gateway (`/gw?u={PATH}`) yields a
  // nonsensical base, so relative URIs there fall back to the absolute form
  // and the fetch reports whatever the server answers.
  let relBase = plUrl;
  if (!isDirect) {
    const prefix = gateway!.slice(0, Math.max(0, gateway!.indexOf("{PATH}")));
    const dir = input.playlistPathOrUrl.slice(0, input.playlistPathOrUrl.lastIndexOf("/") + 1);
    try { relBase = new URL(prefix + dir, plUrl).href; } catch { relBase = plUrl; }
  }

  // Parse: media sequence, segment lines (absolute or relative), key tags.
  let mediaSequence = 0;
  const segLines: { uri: string; seq: number }[] = [];
  const durations: number[] = [];
  const keyTags: { attrs: Record<string, string>; before: number }[] = [];
  let pendingSeq = -1;
  for (const raw of pl.body.split(/\r?\n/)) {
    const line = raw.trim();
    if (!line) continue;
    if (line.startsWith("#EXT-X-MEDIA-SEQUENCE:")) { mediaSequence = Number(line.split(":")[1]) || 0; continue; }
    if (line.startsWith("#EXT-X-KEY:")) { keyTags.push({ attrs: parseAttrs(line), before: segLines.length }); continue; }
    if (line.startsWith("#EXTINF:")) { durations.push(Number(/#EXTINF:([\d.]+)/.exec(line)?.[1] ?? 0)); pendingSeq = mediaSequence + segLines.length; continue; }
    if (line.startsWith("#")) continue;
    segLines.push({ uri: resolveUri(line, relBase), seq: pendingSeq >= 0 ? pendingSeq : mediaSequence + segLines.length });
  }
  if (segLines.length === 0) throw new Error("playlist has no segments");

  // Key tag in force for the first segment (default: none).
  const firstKey = keyTags[0] ?? null;
  const method = firstKey?.attrs.METHOD ?? "NONE";
  const keyFormat = firstKey?.attrs.KEYFORMAT ?? "identity";
  let encryption: HlsChainResult["encryption"] = null;
  let keyBuf: Buffer | null = null;
  let keyStatus = 0;
  if (method === "AES-128" && (keyFormat === "identity" || keyFormat === "")) {
    const keyRef = firstKey!.attrs.URI || input.keyUrl;
    const keyUri = keyRef.includes("{PATH}") ? keyRef.replaceAll("{PATH}", encodeURIComponent(firstKey!.attrs.URI ?? "")) : resolveUri(keyRef, relBase);
    const kr = await get(keyUri, input, true);
    keyStatus = kr.status;
    // A 16-byte body is the only acceptable AES-128 key; anything else (404
    // HTML, JSON error envelope) is NOT a key.
    if (kr.status === 200 && kr.buf.length === 16) keyBuf = kr.buf;
    const tagIv = firstKey!.attrs.IV ? firstKey!.attrs.IV.replace(/^0x/i, "").padStart(32, "0") : null;
    encryption = { method, keyFormat, ivHex: tagIv ?? "", ivSource: tagIv ? "tag" : "sequence" };
  } else if (method !== "NONE") {
    encryption = { method, keyFormat, ivHex: "", ivSource: "zero" };
  }

  await ensureDir(input.outputRoot);
  await writeFile(artifactPath(input.outputRoot, "playlist.m3u8"), pl.body);

  const decrypted: HlsSegmentResult[] = [];
  const cap = Math.min(input.maxSegments ?? 2, segLines.length);
  for (let i = 0; i < cap; i++) {
    const seg = segLines[i]!;
    if (!keyBuf) { decrypted.push({ index: i, url: seg.uri, status: 0, bytes: 0, syncOk: false, note: method === "NONE" ? "unencrypted playlist" : `unsupported key format ${method}/${keyFormat}` }); continue; }
    const sr = await get(seg.uri, input, true);
    if (sr.status !== 200 || !sr.complete) { decrypted.push({ index: i, url: seg.uri, status: sr.status, bytes: sr.buf.length, syncOk: false, note: sr.complete ? "segment fetch failed" : "segment truncated by maxBytes" }); continue; }
    const iv = encryption?.ivSource === "tag" ? Buffer.from(encryption.ivHex, "hex") : encryption?.ivSource === "sequence" ? seqIv(seg.seq) : Buffer.alloc(16);
    try {
      const d = createDecipheriv("aes-128-cbc", keyBuf, iv);
      const out = Buffer.concat([d.update(sr.buf), d.final()]);
      const syncOk = out.length >= 189 && out[0] === 0x47 && out[188] === 0x47;
      await writeFile(artifactPath(input.outputRoot, `seg${i}.ts`), out);
      decrypted.push({ index: i, url: seg.uri, status: sr.status, bytes: out.length, syncOk });
    } catch { decrypted.push({ index: i, url: seg.uri, status: sr.status, bytes: sr.buf.length, syncOk: false, note: "decrypt failed (padding)" }); }
  }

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

  const body = JSON.stringify({ plUrl, segments: segLines.length, durationSec: durations.reduce((p, c) => p + c, 0), encryption, keyBytes: keyBuf?.length ?? 0, keyStatus, decrypted, arbitraryPathSigned, segmentUrlSigned }, null, 2);
  const artifact = await writeArtifact(input.outputRoot, "hls_chain.json", body);
  return {
    playlistUrl: plUrl,
    playlistStatus: pl.status,
    segments: segLines.length,
    durationSec: Number(durations.reduce((p, c) => p + c, 0).toFixed(1)),
    encryption, keyBytes: keyBuf?.length ?? 0, keyStatus,
    decrypted, arbitraryPathSigned, segmentUrlSigned,
    artifacts: [artifact],
  };
};
