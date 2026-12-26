import { command } from "../../cli/shared.js";

export default command({ usage: "analyze-gates <jsDir> <outdir>", desc: "auth-gate static analysis", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [jsDir, dir] = positional as [string, string, ...string[]];

const { analyzeGates } = await import("../../domain/gates.js");
out(await analyzeGates({ jsDir, outputRoot: dir }));
return 0;
} });
