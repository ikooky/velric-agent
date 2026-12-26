import { command } from "../../cli/shared.js";

export default command({ usage: "site-map <baseUrl> <outdir>", desc: "structured site map", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [b, dir] = positional as [string, string, ...string[]];

const { buildSiteMap } = await import("../../domain/siteMap.js");
out(await buildSiteMap({ baseUrl: b, outputRoot: dir, runtimeMode: (flags.mode === "depth" || flags.mode === "coverage" || flags.mode === "both" ? flags.mode : "static-only"), appType: typeof flags.app === "string" ? flags.app : undefined }));
return 0;
} });
