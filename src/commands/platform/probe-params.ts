import { command } from "../../cli/shared.js";

export default command({ usage: "probe-params <params_merged.json> <outdir>", desc: "per-param differential probe (--max N)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [mergedFile, dir] = positional as [string, string, ...string[]];

const { probeParams } = await import("../../application/paramProbe.js");
out(
  await probeParams({
    mergedFile,
    outputRoot: dir,
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxEndpoints: num(flags.max),
  }),
);
return 0;
} });
