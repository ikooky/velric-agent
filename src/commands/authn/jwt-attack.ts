import { command } from "../../cli/shared.js";

export default command({ usage: "jwt-attack <token> <endpoint> <outdir>", desc: "JWT attack suite (alg confusion/weak key/kid, --public-key-file)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [token, endpoint, dir] = positional as [string, string, string, ...string[]];

const { probeJwtAttack } = await import("../../domain/jwtAttack.js");
const cand = jarr(flags, "candidates");
const r = await probeJwtAttack({
  token, endpoint, outputRoot: dir,
  headers: await jobj<Record<string, string>>(flags, "headers"),
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  secretCandidates: cand,
  publicKeyPem: typeof flags["public-key-file"] === "string" ? await import("node:fs/promises").then(fs => fs.readFile(flags["public-key-file"] as string, "utf8")) : undefined,
});
out(r);
return r.attacks.some(a => a.verdict === "vulnerable") ? 0 : 1;
} });
