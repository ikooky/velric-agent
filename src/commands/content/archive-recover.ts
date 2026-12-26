import { command } from "../../cli/shared.js";

export default command({ usage: "archive-recover <url> <outdir>", desc: "blocked-page archive recovery", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [u, dir] = positional as [string, string, ...string[]];

const { recoverUrl } = await import("../../domain/archive.js");
out(await recoverUrl({ url: u, outputRoot: dir, proxy: await resolveProxy(flags) }));
return 0;
} });
