import { command } from "../../cli/shared.js";

export default command({ usage: "deobfuscate <jsDir> <outdir>", desc: "JS corpus deobfuscation (--action analyze)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [jsDir, dir] = positional as [string, string, ...string[]];

const action = flags.action;
if (action === "analyze") {
  const { analyzeCorpus } = await import("../../domain/jsAnalyze.js");
  out(await analyzeCorpus({ jsDir, outputRoot: dir, maxFiles: num(flags["max-files"]), maxFileBytes: num(flags["max-file-bytes"]) }));
} else {
  const { deobfuscateCorpus } = await import("../../domain/deobf.js");
  out(await deobfuscateCorpus({ jsDir, outputRoot: dir, maxFiles: num(flags["max-files"]), maxFileBytes: num(flags["max-file-bytes"]) }));
}
return 0;
} });
