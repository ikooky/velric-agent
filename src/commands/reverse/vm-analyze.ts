import { command } from "../../cli/shared.js";

export default command({ usage: "vm-analyze <jsDir> <outdir>", desc: "JS VM interpreter static reverse (opcode table, dispatch, state slots)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [jsDir, dir] = positional as [string, string, ...string[]];

const { analyzeVmCorpus } = await import("../../domain/vmAnalyze.js");
out(await analyzeVmCorpus({ jsDir, outputRoot: dir, maxFiles: num(flags["max-files"]), minInterpreterScore: num(flags["min-score"]) }));
return 0;
} });
