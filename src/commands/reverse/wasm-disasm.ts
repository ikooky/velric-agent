import { command } from "../../cli/shared.js";

export default command({ usage: "wasm-disasm <file.wasm> <outdir>", desc: "full WASM disassembly (all opcodes, callgraph)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [file, dir] = positional as [string, string, ...string[]];

const { disassembleWasm } = await import("../../domain/wasmDisasm.js");
const r = await disassembleWasm({ file, outputRoot: dir, maxFunctions: num(flags["max-functions"]) });
out({ file: r.file, bytes: r.bytes, functions: r.functions, disassembled: r.disassembled, callgraphEdges: r.callgraph.length, topCalls: r.callgraph.slice(0, 20), artifacts: r.artifacts });
return 0;
} });
