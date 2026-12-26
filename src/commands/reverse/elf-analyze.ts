import { command } from "../../cli/shared.js";

export default command({ usage: "elf-analyze <binary> <outdir>", desc: "ELF static analysis (sections/symbols/hardening/imports)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [file, dir] = positional as [string, string, ...string[]];

const { analyzeElf } = await import("../../domain/elfAnalyze.js");
out(await analyzeElf({ file, outputRoot: dir }));
return 0;
} });
