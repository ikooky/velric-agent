import { command } from "../../cli/shared.js";

export default command({ usage: "envelope-break <envelope.json|inline> <outdir> --keys k1,k2 | --keys-file F | --keys-from-bundle D [--scheme all|name,…]", desc: "encrypted response envelope breaker (bundle-key candidates) (6 built-in derivation schemes)", run: async (ctx) => {    const { positional, flags, out, jarr, jarrObj } = ctx;
const [responseArg, dir] = positional as [string, string, ...string[]];

const inline = (await jarrObj<string>(flags, "keys")) ?? [];
let keys = inline;
// Candidate keys straight out of a harvested bundle (file or directory of .js).
const bundleRef = flags["keys-from-bundle"];
if (typeof bundleRef === "string" && bundleRef !== "") {
  const { readFile, readdir, stat } = await import("node:fs/promises");
  const { join } = await import("node:path");
  const { harvestBundleKeys } = await import("../../domain/envelopeBreak.js");
  const files = (await stat(bundleRef)).isDirectory() ? (await readdir(bundleRef)).filter((f) => f.endsWith(".js")).map((f) => join(bundleRef, f)) : [bundleRef];
  const harvested = new Set<string>(inline);
  for (const f of files) for (const k of harvestBundleKeys(await readFile(f, "utf8")).keys) harvested.add(k);
  keys = [...harvested];
}
if (keys.length === 0) { console.error("no candidate keys: pass --keys k1,k2, --keys-file F or --keys-from-bundle <jsFileOrDir>"); return 2; }
const { crackEnvelope } = await import("../../domain/envelopeBreak.js");
const r = await crackEnvelope({ response: responseArg, outputRoot: dir, keys, schemes: jarr(flags, "scheme")?.[0] === "all" || !jarr(flags, "scheme") ? undefined : jarr(flags, "scheme") });
out({ cracked: r.cracked, keyUsed: r.keyUsed, scheme: r.scheme, plaintextPrefix: r.plaintextPrefix, parsed: r.parsed, tried: r.tried, artifacts: r.artifacts });
return r.cracked ? 0 : 1;
} });
