import { command } from "../../cli/shared.js";

export default command({ usage: "sourcemaps <jsDir> <outdir>", desc: "source-map leak detection (--base URL)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [dir, outDir] = positional as [string, string, ...string[]];

const { detectSourceMaps } = await import("../../domain/sourcemap.js");
out(await detectSourceMaps({ outputRoot: outDir, jsDir: dir, baseUrl: typeof flags.base === "string" ? flags.base : undefined, proxy: await resolveProxy(flags) }));
return 0;
} });
