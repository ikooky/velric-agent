import { command } from "../../cli/shared.js";

export default command({ usage: "pii-scan <recordRoot> <outdir>", desc: "PII/credential exposure scan over recorded traffic", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [recordRoot, dir] = positional as [string, string, ...string[]];

const { scanTrafficPii } = await import("../../domain/piiScan.js");
const r = await scanTrafficPii({
  recordRoot, outputRoot: dir,
  skipBinary: flags["skip-binary"] === true,
  maxBlobs: num(flags["max-blobs"]),
});
out({ blobsScanned: r.blobsScanned, exposures: r.exposures.map((e) => ({ method: e.method, url: e.url, kinds: e.kinds })), credentialPairs: r.credentialPairs.map((c) => ({ name: c.name, url: c.url, method: c.method })), artifacts: r.artifacts });
return r.exposures.length || r.credentialPairs.length ? 0 : 1;
} });
