import { command } from "../../cli/shared.js";

export default command({ usage: "dom-sinks <jsDir> <outdir>", desc: "DOM-XSS taint chain scan", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [jsDir, dir] = positional as [string, string, ...string[]];

const { scanDomSinks } = await import("../../domain/domSinks.js");
out(await scanDomSinks({ jsDir, outputRoot: dir }));
return 0;
} });
