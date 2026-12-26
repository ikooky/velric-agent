import { command } from "../../cli/shared.js";

export default command({ usage: "wasm-analyze <file.wasm> <outdir>", desc: "WASM static analysis (imports/exports/symbol recovery)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [file, dir] = positional as [string, string, ...string[]];

const { analyzeWasm } = await import("../../domain/wasmAnalyze.js");
out(await analyzeWasm({ file, outputRoot: dir }));
return 0;
} });
