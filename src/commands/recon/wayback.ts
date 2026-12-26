import { command } from "../../cli/shared.js";

export default command({ usage: "wayback <domain> <outdir>", desc: "historical URLs from web.archive.org", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [target, dir] = positional as [string, string, ...string[]];

const { fetchWayback } = await import("../../domain/sourcemap.js");
out(await fetchWayback({ target, outputRoot: dir, maxUrls: num(flags.max), proxy: await resolveProxy(flags) }));
return 0;
} });
