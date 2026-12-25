import { describe, it, expect, afterAll } from "vitest";
import { createCipheriv, randomBytes } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import { join } from "node:path";
import { mockServer, runCommand, tmpOut, rmOut, closeAllServers, type MockServer } from "./helpers.js";

const enc = (buf: Buffer, key: Buffer, iv: Buffer): Buffer => { const c = createCipheriv("aes-128-cbc", key, iv); return Buffer.concat([c.update(buf), c.final()]); };
const tsPacket = (n: number): Buffer => { const p = Buffer.alloc(188 * 20); for (let i = 0; i < 20; i++) p[i * 188] = 0x47; p.write(`seg${n}`, 10, "latin1"); return p; };
const seqIv = (seq: number): Buffer => { const iv = Buffer.alloc(16); iv.writeBigUInt64BE(BigInt(seq), 8); return iv; };
// MP4 box: size (4 bytes BE) then type (4 bytes)
const fmp4 = (n: number): Buffer => { const b = Buffer.alloc(4096); b.writeUInt32BE(0x1000, 0); b.write("ftyp", 4, "latin1"); b.write(`seg${n}`, 100, "latin1"); return b; };

describe("hls-chain", () => {
  afterAll(closeAllServers);
  const KEY1 = randomBytes(16); const KEY2 = randomBytes(16);

  it("key rotation: two EXT-X-KEY tags, each segment decrypted with the key in force at its position", async () => {
    const srv = await mockServer({
      "GET /k1": (_h, res) => { res.writeHead(200, { "content-type": "application/octet-stream" }).end(KEY1); },
      "GET /k2": (_h, res) => { res.writeHead(200, { "content-type": "application/octet-stream" }).end(KEY2); },
      "GET /pl.m3u8": (_h, res) => { res.writeHead(200, { "content-type": "application/vnd.apple.mpegurl" }).end(`#EXTM3U\n#EXT-X-MEDIA-SEQUENCE:10\n#EXT-X-KEY:METHOD=AES-128,URI="/k1"\n#EXTINF:10,\n/s0.ts\n#EXTINF:10,\n/s1.ts\n#EXT-X-KEY:METHOD=AES-128,URI="/k2"\n#EXTINF:10,\n/s2.ts\n#EXT-X-ENDLIST\n`); },
      "GET /s0.ts": (_h, res) => { res.writeHead(200).end(enc(tsPacket(0), KEY1, seqIv(10))); },
      "GET /s1.ts": (_h, res) => { res.writeHead(200).end(enc(tsPacket(1), KEY1, seqIv(11))); },
      "GET /s2.ts": (_h, res) => { res.writeHead(200).end(enc(tsPacket(2), KEY2, seqIv(12))); },
    });
    const out = await tmpOut("hls-");
    const r = await runCommand("hls-chain", ["none", `${srv.url}/pl.m3u8`, out], { "max-segments": "3", "no-probe-arbitrary": true });
    const j = r.json as { decrypted: { syncOk: boolean; keyIndex?: number }[]; keyCount: number; segments: number };
    await rmOut(out); await srv.close();
    expect(r.code).toBe(0);
    expect(j.segments).toBe(3);
    expect(j.keyCount).toBe(2);
    expect(j.decrypted.map((d) => d.syncOk)).toEqual([true, true, true]);
    expect(j.decrypted.map((d) => d.keyIndex)).toEqual([0, 0, 1]);
  });

  it("fMP4: #EXT-X-MAP init section is fetched (decrypted when keyed) and segments are saved as .m4s", async () => {
    const srv = await mockServer({
      "GET /k": (_h, res) => { res.writeHead(200).end(KEY1); },
      "GET /v.m3u8": (_h, res) => { res.writeHead(200).end(`#EXTM3U\n#EXT-X-VERSION:7\n#EXT-X-MAP:URI="/init.mp4"\n#EXT-X-KEY:METHOD=AES-128,URI="/k",IV=0x00000000000000000000000000000001\n#EXTINF:4,\n/seg0.m4s\n#EXTINF:4,\n/seg1.m4s\n`); },
      "GET /init.mp4": (_h, res) => { res.writeHead(200).end(fmp4(9)); },
      // RFC 8216 §5.2: a KEY tag WITH an IV attribute applies that IV to every segment it governs
      "GET /seg0.m4s": (_h, res) => { res.writeHead(200).end(enc(fmp4(0), KEY1, seqIv(1))); },
      "GET /seg1.m4s": (_h, res) => { res.writeHead(200).end(enc(fmp4(1), KEY1, seqIv(1))); },
    });
    const out = await tmpOut("hls2-");
    const r = await runCommand("hls-chain", ["none", `${srv.url}/v.m3u8`, out], { "max-segments": "2", "no-probe-arbitrary": true });
    const init = await stat(join(out, "init.mp4")).catch(() => null);
    const seg0 = await stat(join(out, "seg0.m4s")).catch(() => null);
    await rmOut(out); await srv.close();
    expect(r.code).toBe(0);
    expect(init?.isFile()).toBe(true);
    expect(seg0?.isFile()).toBe(true);
    const j = r.json as { container: string; init: { status: number; bytes: number } | null; decrypted: { syncOk: boolean }[] };
    expect(j.container).toBe("fmp4");
    expect(j.init?.status).toBe(200);
    // fMP4 segments have no 0x47 sync; "ok" = decrypt succeeded and the box header is sane
    expect(j.decrypted.map((d) => d.syncOk)).toEqual([true, true]);
  });

  it("--all downloads every segment (resumable: existing files are skipped) and writes the concat list", async () => {
    let hits = 0;
    const srv = await mockServer({
      "GET /e.m3u8": (_h, res) => { res.writeHead(200).end(`#EXTM3U\n#EXTINF:5,\n/x0.ts\n#EXTINF:5,\n/x1.ts\n#EXTINF:5,\n/x2.ts\n#EXTINF:5,\n/x3.ts\n`); },
      "GET /x*": (_h, res) => { hits++; res.writeHead(200).end(tsPacket(hits)); },
    });
    const out = await tmpOut("hls3-");
    const r1 = await runCommand("hls-chain", ["none", `${srv.url}/e.m3u8`, out], { all: true, "no-probe-arbitrary": true });
    const first = hits;
    const r2 = await runCommand("hls-chain", ["none", `${srv.url}/e.m3u8`, out], { all: true, "no-probe-arbitrary": true });
    const list = await readFile(join(out, "concat.txt"), "utf8");
    await rmOut(out); await srv.close();
    expect((r1.json as { decrypted: unknown[] }).decrypted).toHaveLength(4);
    expect(first).toBe(4);
    // resume: the 4 segment files exist → no re-download (only the playlist is refetched)
    expect(hits - first).toBe(0);
    expect(r2.code).toBe(0);
    expect(list.split("\n").filter(Boolean)).toHaveLength(4);
  });

  it("SAMPLE-AES is reported with its keyformat and never decrypted; exit 1", async () => {
    const srv = await mockServer({
      "GET /s.m3u8": (_h, res) => { res.writeHead(200).end(`#EXTM3U\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI="skd://x",KEYFORMAT="com.apple.streamingkeydelivery"\n#EXTINF:10,\n/s0.ts\n`); },
    });
    const out = await tmpOut("hls4-");
    const r = await runCommand("hls-chain", ["none", `${srv.url}/s.m3u8`, out], { "no-probe-arbitrary": true });
    await rmOut(out); await srv.close();
    expect(r.code).toBe(1);
    expect((r.json as { encryption: { method: string; keyFormat: string } }).encryption).toMatchObject({ method: "SAMPLE-AES", keyFormat: "com.apple.streamingkeydelivery" });
  });
});
