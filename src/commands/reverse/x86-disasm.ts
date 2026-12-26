import { command } from "../../cli/shared.js";

export default command({ usage: "x86-disasm <elf> <outdir>", desc: "x86 ELF instruction-level disassembly (capstone-wasm optional)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [file, dir] = positional as [string, string, ...string[]];

const { disassembleX86 } = await import("../../domain/x86Disasm.js");
const r = await disassembleX86({ file, outputRoot: dir, maxFunctions: num(flags["max-functions"]), maxInstrs: num(flags["max-instrs"]) });
out({ file: r.file, engine: r.engine, arch: r.arch, degraded: r.degraded, reason: r.reason, bytes: r.bytes, functions: r.functions, disassembled: r.disassembled, calls: r.importsUsed.slice(0, 40), topFunctions: r.details.map(f => ({ name: f.name, address: f.address, size: f.size, instrs: f.instrs.length })), artifacts: r.artifacts });
return 0;
} });
