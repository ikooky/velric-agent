import { command } from "../../cli/shared.js";
import { harvestStatic } from "../../application/harvest.js";

export default command({ usage: "harvest <url> <outdir>", desc: "static SPA bundle harvest", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [base, dir] = positional as [string, string, ...string[]];

out(
  await harvestStatic({
    baseUrl: base,
    outputRoot: dir,
    proxy: await resolveProxy(flags),
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    timeoutMs: num(flags.timeout),
  }),
);
return 0;
} });
