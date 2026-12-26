import { join } from "node:path";
import { command } from "../../cli/shared.js";

export default command({ usage: "hls-chain <gateway-{PATH}|url> <playlistPath|url> <outdir> [--key-url U] [--token T] [--max-segments 2 | --all] [--no-probe-arbitrary]", desc: "HLS capability chain: playlist + key rotation + fMP4 init + segment decrypt (TS sync / fMP4 box verified); --all resumable full download + concat list", run: async (ctx) => {    const { positional, flags, out, num, resolveProxy } = ctx;
const [gateway, path, dir] = positional as [string, string, string, ...string[]];

const { extractHlsChain } = await import("../../domain/hlsChain.js");
const gatewayT = gateway.includes("{PATH}") ? gateway : path.startsWith("http") ? "none" : gateway;
const r = await extractHlsChain({ gatewayTemplate: gatewayT, playlistPathOrUrl: path, keyUrl: String(flags["key-url"] ?? path), outputRoot: dir, token: typeof flags.token === "string" ? flags.token : undefined, headers: undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), maxSegments: num(flags["max-segments"]), all: flags.all === true, probeArbitrary: flags["no-probe-arbitrary"] !== true });
out({ playlistStatus: r.playlistStatus, container: r.container, segments: r.segments, durationSec: r.durationSec, encryption: r.encryption, keys: r.keys, keyCount: r.keyCount, keyBytes: r.keyBytes, keyStatus: r.keyStatus, init: r.init, decrypted: r.decrypted, arbitraryPathSigned: r.arbitraryPathSigned, segmentUrlSigned: r.segmentUrlSigned, concat: join(dir, "concat.txt"), artifacts: r.artifacts });
// 0 = at least one segment decrypted and verified (TS sync / fMP4 box); 1 = ran, nothing verified.
return r.decrypted.some((d) => d.syncOk) ? 0 : 1;
} });
