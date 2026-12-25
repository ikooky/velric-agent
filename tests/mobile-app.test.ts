import { describe, it, expect, afterAll } from "vitest";
import { mkdtemp, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import http from "node:http";
import { createHmac, createCipheriv, createHash } from "node:crypto";
import { zipSync, strToU8, deflateSync } from "fflate";

const servers: http.Server[] = [];
const mk = (h: http.RequestListener, port: number): Promise<void> => new Promise((r) => { const s = http.createServer(h); servers.push(s); s.listen(port, "127.0.0.1", () => r()); });
afterAll(() => { for (const s of servers) s.close(); });
const body = async (req: http.IncomingMessage): Promise<string> => { let b = ""; for await (const c of req) b += c; return b; };

// —— Envelope cipher: independent implementation of the dual-SHA256 split so a
//    regression in the tool's deriver is caught instead of mirrored ———
const sha = (b: Buffer): Buffer => createHash("sha256").update(b).digest();
const encrypt = (key: string, plain: string): string => {
  const k = Buffer.from(key, "utf8");
  const salt = Buffer.from("abcdefghijkl");
  const i = Buffer.concat([k, salt]);
  const half = i.length >> 1;
  const l = sha(i).subarray(8, 24);
  const m = Buffer.concat([l, i.subarray(0, half)]);
  const g = Buffer.concat([i.subarray(half), l]);
  const keyOut = Buffer.concat([sha(m).subarray(0, 8), sha(g).subarray(8, 24), sha(m).subarray(24)]);
  const iv = Buffer.concat([sha(g).subarray(0, 4), sha(m).subarray(12, 20), sha(g).subarray(28)]);
  const c = createCipheriv("aes-256-cbc", keyOut, iv);
  return Buffer.concat([salt, c.update(Buffer.from(plain, "utf8")), c.final()]).toString("base64");
};

// Synthetic protocol constants (no real target material).
const ENV_KEY = "a3f1c9d2e7b405869a1c3d5e7f9b1a3c";
const SIGN_KEY = "synthetic-sign-key-0001";

describe("envelope-break", () => {
  it("cracks the AES envelope with the right candidate key (inline JSON)", { timeout: 20000 }, async () => {
    const dir = await mkdtemp(join(tmpdir(), "eb-"));
    const { crackEnvelope } = await import("../src/domain/envelopeBreak.js");
    const r = await crackEnvelope({ response: JSON.stringify({ code: 200, data: encrypt(ENV_KEY, JSON.stringify({ uid: 1, note: "structure-only" })) }), outputRoot: join(dir, "o"), keys: ["wrong-key-123456", ENV_KEY] });
    expect(r.cracked).toBe(true);
    expect(r.keyUsed).toBe(ENV_KEY);
    expect(r.tried[0]?.ok).toBe(false);
    expect((r.parsed as { uid?: number })?.uid).toBe(1);
  });

  it("reads an envelope from an absolute file path", { timeout: 20000 }, async () => {
    const dir = await mkdtemp(join(tmpdir(), "eb-"));
    const f = join(dir, "env.json");
    await writeFile(f, JSON.stringify({ code: 200, data: encrypt(ENV_KEY, JSON.stringify({ list: [1, 2, 3] })) }));
    const { crackEnvelope } = await import("../src/domain/envelopeBreak.js");
    const r = await crackEnvelope({ response: f, outputRoot: join(dir, "o"), keys: [ENV_KEY] });
    expect((r.parsed as { list: number[] })?.list).toEqual([1, 2, 3]);
  });

  it("a missing absolute path surfaces ENOENT instead of being re-parsed as JSON", { timeout: 20000 }, async () => {
    const dir = await mkdtemp(join(tmpdir(), "eb-"));
    const { crackEnvelope } = await import("../src/domain/envelopeBreak.js");
    await expect(crackEnvelope({ response: "/tmp/definitely-missing-envelope.json", outputRoot: join(dir, "o"), keys: [ENV_KEY] })).rejects.toThrow(/ENOENT/);
  });

  it("rejects a document without a data field", { timeout: 20000 }, async () => {
    const dir = await mkdtemp(join(tmpdir(), "eb-"));
    const { crackEnvelope } = await import("../src/domain/envelopeBreak.js");
    await expect(crackEnvelope({ response: JSON.stringify({ code: 5009, msg: "x" }), outputRoot: join(dir, "o"), keys: [ENV_KEY] })).rejects.toThrow(/no data field/);
  });

  it("reports failure honestly with only wrong keys", { timeout: 20000 }, async () => {
    const dir = await mkdtemp(join(tmpdir(), "eb2-"));
    const { crackEnvelope } = await import("../src/domain/envelopeBreak.js");
    const r = await crackEnvelope({ response: JSON.stringify({ code: 200, data: encrypt("real-key-aaaaaaaaaaaa", "x") }), outputRoot: join(dir, "o"), keys: ["nope1", "nope2"] });
    expect(r.cracked).toBe(false);
    expect(r.tried.every((t) => !t.ok)).toBe(true);
  });

  it("harvests candidate keys from a bundle snippet", () => {
    return import("../src/domain/envelopeBreak.js").then(({ harvestBundleKeys }) => {
      const h = harvestBundleKeys(`class A{static interfaceKey="candidate-key-123456"} const x="0123456789abcdef0123456789abcdef"; https://api.example-backbone.net/x`);
      expect(h.keys).toContain("candidate-key-123456");
      expect(h.keys).toContain("0123456789abcdef0123456789abcdef");
      expect(h.urls).toContain("https://api.example-backbone.net/x");
    });
  });
});

describe("app-api signed replay", () => {
  it("JSON: canonical form produces the exact server-verified HMAC and decrypts the envelope", { timeout: 20000 }, async () => {
    await mk(async (req, res) => {
      const auth = req.headers.authorization;
      const xak = req.headers["x-api-key"] as string | undefined;
      if (!auth || !xak) { res.writeHead(401).end("no token"); return; }
      const m = /timestamp=(\d+);sign=([0-9a-f]+);nonce=([0-9a-f]+)/.exec(xak);
      if (!m) { res.writeHead(400).end("bad header"); return; }
      // Independent re-derivation of the canonical JSON form (key order matters).
      const expected = createHmac("sha1", SIGN_KEY).update(JSON.stringify({ nonce: m[3], path: req.url?.split("?")[0], timestamp: Number(m[1]), token: auth, userAgent: "okhttp/4.12.0" })).digest("hex");
      if (expected !== m[2]) { res.writeHead(403).end("bad sign"); return; }
      res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ code: 200, data: encrypt(ENV_KEY, JSON.stringify({ ok: true, items: [1, 2, 3] })) }));
    }, 18401);
    const dir = await mkdtemp(join(tmpdir(), "aa-"));
    const { callAppApi } = await import("../src/domain/appApi.js");
    const r = await callAppApi({
      outputRoot: join(dir, "o"),
      calls: [{
        name: "probe", url: "http://127.0.0.1:18401/api/app/ping/check",
        scheme: { header: "x-api-key", algo: "sha1", key: SIGN_KEY, message: "JSON:nonce,path,timestamp,token,userAgent", headerValue: "timestamp={ts};sign={sign};nonce={nonce}" },
        token: "tok-abc", bodyCipherKey: ENV_KEY,
      }],
    });
    expect(r.results[0]?.status).toBe(200);
    expect((r.results[0]?.decrypted as { ok?: boolean })?.ok).toBe(true);
    expect(r.results[0]?.decryptError).toBeUndefined();
  });

  it("template form + every {sign} occurrence substituted (header carrying the signature twice)", { timeout: 20000 }, async () => {
    await mk((req, res) => {
      const h = req.headers["x-sig"] as string;
      const parts = h.split(";");
      // both halves must be the same HMAC over "<path>|<ts>"
      const [a, ts] = parts[0]!.split("@");
      const expected = createHmac("sha256", SIGN_KEY).update(`${req.url}|${ts}`).digest("hex");
      res.writeHead(parts.length === 2 && parts[1] === a && a === expected ? 200 : 403).end(expected === a ? "ok" : "bad");
    }, 18411);
    const dir = await mkdtemp(join(tmpdir(), "aa-"));
    const { callAppApi } = await import("../src/domain/appApi.js");
    const r = await callAppApi({ outputRoot: join(dir, "o"), calls: [{ name: "x", url: "http://127.0.0.1:18411/p", scheme: { header: "X-Sig", algo: "sha256", key: SIGN_KEY, message: "{path}|{ts}", headerValue: "{sign}@{ts};{sign}" } }] });
    expect(r.results[0]?.status).toBe(200);
  });

  it("wrong cipher key → decryptError set (not silent undefined)", { timeout: 20000 }, async () => {
    await mk((_req, res) => { res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ code: 200, data: encrypt(ENV_KEY, JSON.stringify({ ok: true })) })); }, 18404);
    const dir = await mkdtemp(join(tmpdir(), "aa2-"));
    const { callAppApi } = await import("../src/domain/appApi.js");
    const r = await callAppApi({ outputRoot: join(dir, "o"), calls: [{ name: "x", url: "http://127.0.0.1:18404/", scheme: { header: "h", algo: "sha256", key: "k", message: "{path}|{ts}", headerValue: "s={sign};t={ts}" }, bodyCipherKey: "not-the-key-at-all-000000000000" }] });
    expect(r.results[0]?.decrypted).toBeUndefined();
    expect(r.results[0]?.decryptError).toMatch(/key rejected/);
  });

  it("rejects unknown JSON: fields before any network call", { timeout: 20000 }, async () => {
    const dir = await mkdtemp(join(tmpdir(), "aa3-"));
    const { callAppApi } = await import("../src/domain/appApi.js");
    await expect(callAppApi({ outputRoot: join(dir, "o"), calls: [{ name: "x", url: "http://127.0.0.1:1/", scheme: { header: "h", algo: "sha256", key: "k", message: "JSON:nonce,bogus", headerValue: "{sign}" } }] })).rejects.toThrow(/unknown field/);
  });
});

describe("device-login minting", () => {
  it("finds the accepted field and proves unlimited accounts", { timeout: 20000 }, async () => {
    await mk(async (req, res) => {
      const b = JSON.parse(await body(req)) as Record<string, string>;
      if (typeof b.devId === "string" && b.devId.length > 10) { res.writeHead(200).end(JSON.stringify({ token: "t".repeat(40) })); return; }
      if (typeof b.deviceId === "string") { res.writeHead(200).end(JSON.stringify({ accessToken: "a".repeat(40) })); return; }
      res.writeHead(400).end(JSON.stringify({ error: "bad" }));
    }, 18402);
    const dir = await mkdtemp(join(tmpdir(), "dl-"));
    const { probeDeviceLogin } = await import("../src/domain/deviceLogin.js");
    const r = await probeDeviceLogin({ url: "http://127.0.0.1:18402/login", outputRoot: join(dir, "o") });
    expect(r.working.map((w) => w.field).sort()).toEqual(["devId", "deviceId"]);
    expect(r.unlimited).toBe(true);
  });

  it("encrypted responses are unwrapped before the token hunt; without the key no false positive", { timeout: 20000 }, async () => {
    await mk(async (req, res) => {
      const b = JSON.parse(await body(req)) as Record<string, string>;
      const ok = typeof b.uuid === "string" && b.uuid.length > 10;
      res.writeHead(ok ? 200 : 400).end(JSON.stringify(ok ? { code: 200, data: encrypt(ENV_KEY, JSON.stringify({ webToken: "w".repeat(40) })) } : { code: 400 }));
    }, 18405);
    const dir = await mkdtemp(join(tmpdir(), "dl2-"));
    const { probeDeviceLogin } = await import("../src/domain/deviceLogin.js");
    const r = await probeDeviceLogin({ url: "http://127.0.0.1:18405/login", outputRoot: join(dir, "o"), cipherKey: ENV_KEY });
    expect(r.working.map((w) => [w.field, w.tokenField])).toEqual([["uuid", "webToken"]]);
    expect(r.unlimited).toBe(true);
    const r2 = await probeDeviceLogin({ url: "http://127.0.0.1:18405/login", outputRoot: join(dir, "o2") });
    expect(r2.working).toEqual([]);
    expect(r2.unlimited).toBe(false);
  });

  it("bodyTemplate mode: {DEVICE} substituted, unlimited proven with a second distinct id", { timeout: 20000 }, async () => {
    const seen = new Set<string>();
    await mk(async (req, res) => {
      const id = /"devId":"([^"]+)"/.exec(await body(req))?.[1] ?? "";
      seen.add(id);
      res.writeHead(200).end(JSON.stringify({ token: "t".repeat(40) }));
    }, 18406);
    const dir = await mkdtemp(join(tmpdir(), "dl3-"));
    const { probeDeviceLogin } = await import("../src/domain/deviceLogin.js");
    const r = await probeDeviceLogin({ url: "http://127.0.0.1:18406/login", outputRoot: join(dir, "o"), bodyTemplate: '{"devId":"{DEVICE}","channel":"android"}' });
    expect(r.working[0]?.field).toBe("template");
    expect(r.unlimited).toBe(true);
    expect(seen.size).toBe(2);
  });
});

// —— HLS fixtures ————
const HLS_KEY = Buffer.from("0123456789abcdef");
const enc = (buf: Buffer, iv: Buffer): Buffer => { const c = createCipheriv("aes-128-cbc", HLS_KEY, iv); return Buffer.concat([c.update(buf), c.final()]); };
const tsPacket = (n: number): Buffer => { const p = Buffer.alloc(188 * 20); for (let i = 0; i < 20; i++) p[i * 188] = 0x47; p.write(`seg${n}`, 10, "latin1"); return p; };
const seqIv = (seq: number): Buffer => { const iv = Buffer.alloc(16); iv.writeBigUInt64BE(BigInt(seq), 8); return iv; };

const hlsServer = (playlist: (path: string) => string | null, seg: (name: string, query: string) => Buffer | null): http.RequestListener => (req, res) => {
  const u = new URL(req.url ?? "/", "http://x");
  const p = u.pathname;
  if (p === "/api/app/vid/sec") { res.writeHead(200, { "content-type": "application/octet-stream" }).end(HLS_KEY); return; }
  if (p.startsWith("/api/app/vid/h5/m3u8/")) {
    const out = playlist(decodeURIComponent(p.slice("/api/app/vid/h5/m3u8/".length)));
    if (out === null) { res.writeHead(404).end("not found"); return; }
    res.writeHead(200, { "content-type": "application/vnd.apple.mpegurl" }).end(out);
    return;
  }
  if (p.startsWith("/cdn/")) {
    const out = seg(p.slice(5), u.search);
    if (out) { res.writeHead(200, { "content-type": "video/mp2t" }).end(out); return; }
    res.writeHead(403).end("no signature");
    return;
  }
  res.writeHead(404).end();
};

describe("hls-chain capability proof", () => {
  it("absolute segment URLs + explicit IV: pulls playlist, key, decrypts to TS, flags gateway discipline", { timeout: 30000 }, async () => {
    const IV = Buffer.from("000102030405060708090a0b0c0d0e0f", "hex");
    await mk(hlsServer(
      (path) => path.startsWith("valid/") ? `#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI="/api/app/vid/sec",IV=0x000102030405060708090a0b0c0d0e0f\n#EXTINF:10,\nhttp://127.0.0.1:18403/cdn/s0.ts?md=abc\n#EXTINF:5,\nhttp://127.0.0.1:18403/cdn/s1.ts?md=def\n` : null,
      (name, q) => q ? enc(tsPacket(Number(name[1])), IV) : null,
    ), 18403);
    const dir = await mkdtemp(join(tmpdir(), "hc-"));
    const { extractHlsChain } = await import("../src/domain/hlsChain.js");
    const r = await extractHlsChain({ gatewayTemplate: "http://127.0.0.1:18403/api/app/vid/h5/m3u8/{PATH}", playlistPathOrUrl: "valid/ep1.m3u8", keyUrl: "http://127.0.0.1:18403{PATH}", outputRoot: join(dir, "o"), maxSegments: 2, probeArbitrary: true });
    expect(r.segments).toBe(2);
    expect(r.durationSec).toBe(15);
    expect(r.keyBytes).toBe(16);
    expect(r.encryption).toMatchObject({ method: "AES-128", keyFormat: "identity", ivSource: "tag" });
    expect(r.decrypted.map((d) => d.syncOk)).toEqual([true, true]);
    expect(r.segmentUrlSigned).toBe(true);
    expect(r.arbitraryPathSigned).toBe(false);
  });

  it("RELATIVE segment + key URIs and NO IV attribute → IV = media sequence number (RFC 8216)", { timeout: 30000 }, async () => {
    const srv = http.createServer((req, res) => {
      const u = new URL(req.url ?? "/", "http://x");
      const p = u.pathname;
      // playlist lives at /api/app/vid/h5/m3u8/valid/ep1.m3u8; "../../sec" → /api/app/vid/h5/sec ; "seg0.ts" → /api/app/vid/h5/m3u8/valid/seg0.ts
      if (p === "/api/app/vid/h5/sec") { res.writeHead(200).end(HLS_KEY); return; }
      if (decodeURIComponent(p).endsWith("/ep1.m3u8")) { res.writeHead(200).end(`#EXTM3U\n#EXT-X-VERSION:3\n#EXT-X-TARGETDURATION:10\n#EXT-X-MEDIA-SEQUENCE:7\n#EXT-X-KEY:METHOD=AES-128,URI="../../sec"\n#EXTINF:10,\nseg0.ts\n#EXTINF:10,\nseg1.ts\n#EXT-X-ENDLIST\n`); return; }
      if (p.endsWith("/valid/seg0.ts")) { res.writeHead(200).end(enc(tsPacket(0), seqIv(7))); return; }
      if (p.endsWith("/valid/seg1.ts")) { res.writeHead(200).end(enc(tsPacket(1), seqIv(8))); return; }
      res.writeHead(404).end();
    });
    servers.push(srv);
    await new Promise<void>((r) => srv.listen(18407, "127.0.0.1", () => r()));
    const dir = await mkdtemp(join(tmpdir(), "hc2-"));
    const { extractHlsChain } = await import("../src/domain/hlsChain.js");
    const r = await extractHlsChain({ gatewayTemplate: "http://127.0.0.1:18407/api/app/vid/h5/m3u8/{PATH}", playlistPathOrUrl: "valid/ep1.m3u8", keyUrl: "http://127.0.0.1:18407/api/app/vid/sec", outputRoot: join(dir, "o"), maxSegments: 2, probeArbitrary: false });
    expect(r.segments).toBe(2);
    expect(r.keyBytes).toBe(16);
    expect(r.encryption?.ivSource).toBe("sequence");
    expect(r.decrypted.map((d) => d.syncOk)).toEqual([true, true]);
  });

  it("SAMPLE-AES / FairPlay key format is REPORTED, never treated as AES-128", { timeout: 30000 }, async () => {
    await mk(hlsServer(
      () => `#EXTM3U\n#EXT-X-KEY:METHOD=SAMPLE-AES,URI="https://skd.example.com/key",KEYFORMAT="com.apple.streamingkeydelivery",KEYFORMATVERSIONS="1"\n#EXTINF:10,\nhttp://127.0.0.1:18408/cdn/s0.ts?md=abc\n`,
      () => null,
    ), 18408);
    const dir = await mkdtemp(join(tmpdir(), "hc3-"));
    const { extractHlsChain } = await import("../src/domain/hlsChain.js");
    const r = await extractHlsChain({ gatewayTemplate: "http://127.0.0.1:18408/api/app/vid/h5/m3u8/{PATH}", playlistPathOrUrl: "ep1.m3u8", keyUrl: "http://127.0.0.1:18408/api/app/vid/sec", outputRoot: join(dir, "o"), maxSegments: 1, probeArbitrary: false });
    expect(r.encryption).toMatchObject({ method: "SAMPLE-AES", keyFormat: "com.apple.streamingkeydelivery" });
    expect(r.keyBytes).toBe(0);
    expect(r.decrypted[0]?.syncOk).toBe(false);
    expect(r.decrypted[0]?.note).toMatch(/unsupported key format/);
  });

  it("a non-16-byte key response (error JSON with HTTP 200) is NOT accepted as a key", { timeout: 30000 }, async () => {
    await mk((req, res) => {
      const p = (req.url ?? "").split("?")[0]!;
      if (p.startsWith("/api/app/vid/h5/m3u8/")) { res.writeHead(200).end(`#EXTM3U\n#EXT-X-KEY:METHOD=AES-128,URI="/missing.key"\n#EXTINF:10,\nhttp://127.0.0.1:18409/cdn/s0.ts\n`); return; }
      if (p === "/missing.key") { res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ code: 404, msg: "key not found" })); return; }
      res.writeHead(200).end(enc(tsPacket(0), Buffer.alloc(16)));
    }, 18409);
    const dir = await mkdtemp(join(tmpdir(), "hc4-"));
    const { extractHlsChain } = await import("../src/domain/hlsChain.js");
    const r = await extractHlsChain({ gatewayTemplate: "http://127.0.0.1:18409/api/app/vid/h5/m3u8/{PATH}", playlistPathOrUrl: "ep1.m3u8", keyUrl: "http://127.0.0.1:18409{PATH}", outputRoot: join(dir, "o"), maxSegments: 1, probeArbitrary: false });
    expect(r.keyBytes).toBe(0);
    expect(r.keyStatus).toBe(200);
    expect(r.decrypted[0]?.syncOk).toBe(false);
    expect(r.decrypted[0]?.note).toMatch(/unsupported|fetch/);
  });

  it("a 200 that is not a playlist is rejected up front", { timeout: 30000 }, async () => {
    await mk((_req, res) => { res.writeHead(200, { "content-type": "application/json" }).end(JSON.stringify({ code: 5009, msg: "invalid token" })); }, 18410);
    const dir = await mkdtemp(join(tmpdir(), "hc5-"));
    const { extractHlsChain } = await import("../src/domain/hlsChain.js");
    await expect(extractHlsChain({ gatewayTemplate: "http://127.0.0.1:18410/api/app/vid/h5/m3u8/{PATH}", playlistPathOrUrl: "ep1.m3u8", keyUrl: "", outputRoot: join(dir, "o") })).rejects.toThrow(/not a playlist/);
  });
});

describe("flutter-analyze static layer", () => {
  it("from an APK: picks arm64 libapp, extracts domains/routes/keys/classes and the Dart version", { timeout: 30000 }, async () => {
    const strings = [
      "package:sample_app/api_service/vid_service.dart",
      "https://api.example-backbone.net",
      "https://cdn.example-backbone.net/api/app/ping/check",
      "/api/app/vid/h5/m3u8/",
      "/media/drama/feed",
      "/mine/login",
      'interfaceKey="abcdef1234567890abcdef1234567890"',
      "onTapDown\u00ff0123456789abcdef0123456789abcdef\u00ffHeroMode",
      "ffffffffffffffffffffffffffffffff",
      "Dart version: 3.5.4",
    ].join("\n");
    const lib = Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46, 2, 1, 1, 0]), Buffer.alloc(64), Buffer.from(strings, "latin1")]);
    const apk = Buffer.from(zipSync({ "lib/arm64-v8a/libapp.so": lib, "lib/arm64-v8a/libflutter.so": lib, "classes.dex": strToU8("x"), "lib/armeabi-v7a/libapp.so": Buffer.from("ELF\u00ffother-arch") }));
    const dir = await mkdtemp(join(tmpdir(), "fa-"));
    const so = join(dir, "app.apk");
    await writeFile(so, apk);
    const { analyzeFlutter } = await import("../src/domain/flutterAnalyze.js");
    const r = await analyzeFlutter({ apkOrSo: so, outputRoot: join(dir, "o") });
    expect(r.libappBytes).toBe(lib.length);
    expect(r.dartVersion).toBe("3.5.4");
    expect(r.counts.domain).toBeGreaterThan(0);
    expect(r.findings.some((f) => f.kind === "route" && f.value.includes("/api/app/"))).toBe(true);
    expect(r.findings.some((f) => f.kind === "dart-class" && f.value.includes("vid_service.dart"))).toBe(true);
    expect(r.findings.some((f) => f.kind === "key" && f.value.includes("abcdef1234"))).toBe(true);
    expect(r.findings.some((f) => f.kind === "key" && f.value === "0123456789abcdef0123456789abcdef")).toBe(true);
    expect(r.findings.some((f) => f.kind === "key" && f.value.startsWith("ffffffff"))).toBe(false); // mask constant filtered
  });

  it("an APK whose libapp.so declares an absurd uncompressed size is rejected without inflating (zip bomb)", { timeout: 30000 }, async () => {
    const name = "lib/arm64-v8a/libapp.so";
    const data = deflateSync(Buffer.alloc(16, 1));
    const claimed = 1024 * 1024 * 1024; // 1 GiB declared, 16 bytes real
    const local = Buffer.alloc(30); local.writeUInt32LE(0x04034b50, 0); local.writeUInt16LE(20, 4); local.writeUInt16LE(0, 6); local.writeUInt16LE(8, 8); local.writeUInt32LE(0, 14); local.writeUInt32LE(data.length, 18); local.writeUInt32LE(claimed, 22); local.writeUInt16LE(name.length, 26); local.writeUInt16LE(0, 28);
    const central = Buffer.alloc(46); central.writeUInt32LE(0x02014b50, 0); central.writeUInt16LE(20, 4); central.writeUInt16LE(20, 6); central.writeUInt16LE(0, 8); central.writeUInt16LE(8, 10); central.writeUInt32LE(0, 16); central.writeUInt32LE(data.length, 20); central.writeUInt32LE(claimed, 24); central.writeUInt16LE(name.length, 28); central.writeUInt16LE(0, 30); central.writeUInt16LE(0, 32); central.writeUInt16LE(0, 34); central.writeUInt16LE(0, 36); central.writeUInt32LE(0, 38); central.writeUInt32LE(0, 42);
    const entry = Buffer.concat([local, Buffer.from(name), data]);
    const cd = Buffer.concat([central, Buffer.from(name)]);
    const eocd = Buffer.alloc(22); eocd.writeUInt32LE(0x06054b50, 0); eocd.writeUInt16LE(0, 4); eocd.writeUInt16LE(0, 6); eocd.writeUInt16LE(1, 8); eocd.writeUInt16LE(1, 10); eocd.writeUInt32LE(cd.length, 12); eocd.writeUInt32LE(entry.length, 16); eocd.writeUInt16LE(0, 20);
    const dir = await mkdtemp(join(tmpdir(), "fa2-"));
    const so = join(dir, "bomb.apk");
    await writeFile(so, Buffer.concat([entry, cd, eocd]));
    const { analyzeFlutter } = await import("../src/domain/flutterAnalyze.js");
    await expect(analyzeFlutter({ apkOrSo: so, outputRoot: join(dir, "o") })).rejects.toThrow(/no libapp/);
  });
});

describe("output-root write boundary", () => {
  it("hls-chain and flutter-analyze refuse a RELATIVE outputRoot (no silent write to cwd)", { timeout: 30000 }, async () => {
    const { extractHlsChain } = await import("../src/domain/hlsChain.js");
    await mk((_req, res) => { res.writeHead(200).end("#EXTM3U\n#EXTINF:1,\nhttp://127.0.0.1:18412/x.ts\n"); }, 18412);
    await expect(extractHlsChain({ gatewayTemplate: "none", playlistPathOrUrl: "http://127.0.0.1:18412/p.m3u8", keyUrl: "", outputRoot: "relative-out", maxSegments: 0, probeArbitrary: false })).rejects.toThrow(/absolute/);
    const { analyzeFlutter } = await import("../src/domain/flutterAnalyze.js");
    const dir = await mkdtemp(join(tmpdir(), "fa3-"));
    const so = join(dir, "libapp.so");
    await writeFile(so, Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.from("x")]));
    await expect(analyzeFlutter({ apkOrSo: so, outputRoot: "relative-out" })).rejects.toThrow(/absolute/);
  });
});

// —— Reviewer-found regressions (each one was a real bug that passed the suite above) ——
describe("review regressions", () => {
  it("device-login: the deviceId recorded in the artifact is the one actually sent on the wire", { timeout: 20000 }, async () => {
    const sent = new Map<string, string>(); // id → field it arrived under
    await mk(async (req, res) => {
      const b = JSON.parse(await body(req)) as Record<string, string>;
      for (const [k, v] of Object.entries(b)) if (typeof v === "string" && v.length > 10) sent.set(v, k);
      const ok = typeof b.devId === "string";
      res.writeHead(ok ? 200 : 400).end(JSON.stringify(ok ? { token: "t".repeat(40) } : { code: 400 }));
    }, 18413);
    const dir = await mkdtemp(join(tmpdir(), "dl4-"));
    const { probeDeviceLogin } = await import("../src/domain/deviceLogin.js");
    const r = await probeDeviceLogin({ url: "http://127.0.0.1:18413/login", outputRoot: join(dir, "o") });
    expect(r.working.length).toBe(1);
    // the artifact is the evidence: every recorded try must carry an id the server actually received
    const { readFile } = await import("node:fs/promises");
    const art = JSON.parse(await readFile(join(dir, "o", "device_login.json"), "utf8")) as { tries: { field: string; deviceId: string }[] };
    expect(art.tries.length).toBe(6);
    for (const t of art.tries) expect(sent.get(t.deviceId), `${t.field}: recorded id never sent`).toBe(t.field);
    // and the accepted row's id arrived under the accepted field
    expect(sent.get(r.working[0]!.deviceId)).toBe("devId");
  });

  it("device-login bodyTemplate: recorded id matches the {DEVICE} substitution actually sent", { timeout: 20000 }, async () => {
    const sent = new Set<string>();
    await mk(async (req, res) => {
      sent.add(/"devId":"([^"]+)"/.exec(await body(req))?.[1] ?? "");
      res.writeHead(200).end(JSON.stringify({ token: "t".repeat(40) }));
    }, 18414);
    const dir = await mkdtemp(join(tmpdir(), "dl5-"));
    const { probeDeviceLogin } = await import("../src/domain/deviceLogin.js");
    const r = await probeDeviceLogin({ url: "http://127.0.0.1:18414/login", outputRoot: join(dir, "o"), bodyTemplate: '{"devId":"{DEVICE}","channel":"android"}' });
    expect(r.working[0] && sent.has(r.working[0].deviceId)).toBe(true);
    expect(r.unlimited).toBe(true);
  });

  it("envelope-break CLI: --keys-file is honoured (was advertised but silently ignored)", { timeout: 20000 }, async () => {
    const dir = await mkdtemp(join(tmpdir(), "eb3-"));
    const env = join(dir, "env.json");
    await writeFile(env, JSON.stringify({ code: 200, data: encrypt(ENV_KEY, JSON.stringify({ ok: 1 })) }));
    const kf = join(dir, "keys.json");
    await writeFile(kf, JSON.stringify(["wrong-aaaaaaaa", ENV_KEY]));
    const { dispatch } = await import("../src/cli/index.js");
    const captured: unknown[] = [];
    const code = await dispatch("envelope-break", [env, join(dir, "o")], { "keys-file": kf }, (v) => captured.push(v));
    expect(code).toBe(0);
    expect((captured[0] as { cracked: boolean; keyUsed?: string }).cracked).toBe(true);
    expect((captured[0] as { keyUsed?: string }).keyUsed).toBe(ENV_KEY);
    // and with NO keys at all → usage error, not a silent "not cracked"
    const code2 = await dispatch("envelope-break", [env, join(dir, "o2")], {}, () => {});
    expect(code2).toBe(2);
  });

  it("envelope-break CLI: --keys-from-bundle harvests candidates from a JS file or directory", { timeout: 20000 }, async () => {
    const dir = await mkdtemp(join(tmpdir(), "eb4-"));
    const env = join(dir, "env.json");
    await writeFile(env, JSON.stringify({ code: 200, data: encrypt(ENV_KEY, JSON.stringify({ ok: 1 })) }));
    const { mkdir } = await import("node:fs/promises");
    const jsDir = join(dir, "js");
    await mkdir(jsDir);
    await writeFile(join(jsDir, "app.js"), `class X{static interfaceKey="${ENV_KEY}"} var other="zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz";`);
    await writeFile(join(jsDir, "readme.txt"), "not js");
    const { dispatch } = await import("../src/cli/index.js");
    const captured: unknown[] = [];
    const code = await dispatch("envelope-break", [env, join(dir, "o")], { "keys-from-bundle": jsDir }, (v) => captured.push(v));
    expect(code).toBe(0);
    expect((captured[0] as { keyUsed?: string }).keyUsed).toBe(ENV_KEY);
  });

  it("flutter-analyze CLI: a file with no recognisable strings exits 1, not 0", { timeout: 20000 }, async () => {
    const dir = await mkdtemp(join(tmpdir(), "fa4-"));
    const so = join(dir, "garbage.so");
    await writeFile(so, Buffer.concat([Buffer.from([0x7f, 0x45, 0x4c, 0x46]), Buffer.alloc(4096, 0x00)]));
    const { dispatch } = await import("../src/cli/index.js");
    expect(await dispatch("flutter-analyze", [so, join(dir, "o")], {}, () => {})).toBe(1);
  });

  it("flutter-analyze: the input size gate applies to a non-.apk file too (was only gated on extension)", { timeout: 20000 }, async () => {
    const dir = await mkdtemp(join(tmpdir(), "fa5-"));
    const big = join(dir, "huge.so");
    // sparse file: 2 GiB logical size, no real data
    const fh = await import("node:fs/promises").then((m) => m.open(big, "w"));
    await fh.truncate(2 * 1024 * 1024 * 1024);
    await fh.close();
    const { analyzeFlutter } = await import("../src/domain/flutterAnalyze.js");
    await expect(analyzeFlutter({ apkOrSo: big, outputRoot: join(dir, "o") })).rejects.toThrow(/too large/);
  });
});

describe("token hunt negative keys", () => {
  it("an error body carrying a long 'tokenInvalid' string is NOT a session", { timeout: 20000 }, async () => {
    await mk((_req, res) => { res.writeHead(200).end(JSON.stringify({ code: 4001, tokenInvalid: "x".repeat(40), msg: "expired" })); }, 18415);
    const dir = await mkdtemp(join(tmpdir(), "dl6-"));
    const { probeDeviceLogin } = await import("../src/domain/deviceLogin.js");
    const r = await probeDeviceLogin({ url: "http://127.0.0.1:18415/login", outputRoot: join(dir, "o") });
    expect(r.working).toEqual([]);
    expect(r.unlimited).toBe(false);
  });
});
