import { command } from "../../cli/shared.js";

export default command({ usage: "enrich <seed...> --out DIR", desc: "asset graph from seeds (DNS+HTTP)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const seeds = positional.filter((p) => !p.startsWith("-"));
const dir = typeof flags.out === "string" ? flags.out : undefined;
if (seeds.length === 0 || !dir) { console.error("usage: velric-agent enrich <seed...> --out DIR"); return 2; }
const { enrichAssets } = await import("../../application/enrich.js");
out(
  await enrichAssets({
    seeds,
    outputRoot: dir,
    proxy: await resolveProxy(flags),
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    timeoutMs: num(flags.timeout),
    http: flags["no-http"] !== true,
  }),
);
return 0;
} });
