import { join } from "node:path";
import { command, type Ctx } from "../shared.js";

/** 逆向 — 静态与指令层 */
export const ReverseHandlers: Record<string, (ctx: Ctx) => Promise<number>> = {
  "vm-analyze": command({ usage: "vm-analyze <jsDir> <outdir>", desc: "JS VM interpreter static reverse (opcode table, dispatch, state slots)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [jsDir, dir] = positional as [string, string, ...string[]];
  
  const { analyzeVmCorpus } = await import("../../domain/vmAnalyze.js");
  out(await analyzeVmCorpus({ jsDir, outputRoot: dir, maxFiles: num(flags["max-files"]), minInterpreterScore: num(flags["min-score"]) }));
  return 0;
  } }),
  "dom-sinks": command({ usage: "dom-sinks <jsDir> <outdir>", desc: "DOM-XSS taint chain scan", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [jsDir, dir] = positional as [string, string, ...string[]];
  
  const { scanDomSinks } = await import("../../domain/domSinks.js");
  out(await scanDomSinks({ jsDir, outputRoot: dir }));
  return 0;
  } }),
  "analyze-gates": command({ usage: "analyze-gates <jsDir> <outdir>", desc: "auth-gate static analysis", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [jsDir, dir] = positional as [string, string, ...string[]];
  
  const { analyzeGates } = await import("../../domain/gates.js");
  out(await analyzeGates({ jsDir, outputRoot: dir }));
  return 0;
  } }),
  "elf-analyze": command({ usage: "elf-analyze <binary> <outdir>", desc: "ELF static analysis (sections/symbols/hardening/imports)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [file, dir] = positional as [string, string, ...string[]];
  
  const { analyzeElf } = await import("../../domain/elfAnalyze.js");
  out(await analyzeElf({ file, outputRoot: dir }));
  return 0;
  } }),
  "wasm-analyze": command({ usage: "wasm-analyze <file.wasm> <outdir>", desc: "WASM static analysis (imports/exports/symbol recovery)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [file, dir] = positional as [string, string, ...string[]];
  
  const { analyzeWasm } = await import("../../domain/wasmAnalyze.js");
  out(await analyzeWasm({ file, outputRoot: dir }));
  return 0;
  } }),
  "dex-analyze": command({ usage: "dex-analyze <file.dex|.apk> <outdir>", desc: "DEX static analysis (strings/classes/methods/URLs)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [file, dir] = positional as [string, string, ...string[]];
  
  const { analyzeDex } = await import("../../domain/dexAnalyze.js");
  let target = file;
  // APK: extract classes.dex in-place to a temp dir next to output
  if (/\.apk$/i.test(file)) {
    const { readFile } = await import("node:fs/promises");
    const { execFile } = await import("node:child_process");
    const { promisify } = await import("node:util");
    const buf = await readFile(file);
    if (buf.readUInt32LE(0) === 0x04034b50) {
      const zipDir = join(dir, "_apk");
      await import("node:fs/promises").then(fs => fs.mkdir(zipDir, { recursive: true }));
      await promisify(execFile)("unzip", ["-o", "-j", file, "classes.dex", "-d", zipDir]);
      target = join(zipDir, "classes.dex");
    }
  }
  out(await analyzeDex({ file: target, outputRoot: dir }));
  return 0;
  } }),
  "wasm-disasm": command({ usage: "wasm-disasm <file.wasm> <outdir>", desc: "full WASM disassembly (all opcodes, callgraph)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [file, dir] = positional as [string, string, ...string[]];
  
  const { disassembleWasm } = await import("../../domain/wasmDisasm.js");
  const r = await disassembleWasm({ file, outputRoot: dir, maxFunctions: num(flags["max-functions"]) });
  out({ file: r.file, bytes: r.bytes, functions: r.functions, disassembled: r.disassembled, callgraphEdges: r.callgraph.length, topCalls: r.callgraph.slice(0, 20), artifacts: r.artifacts });
  return 0;
  } }),
  "dex-disasm": command({ usage: "dex-disasm <file.dex|.apk> <outdir>", desc: "Dalvik bytecode disassembly (smali-level, string xrefs)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [file, dir] = positional as [string, string, ...string[]];
  
  const { disassembleDex } = await import("../../domain/dexDisasm.js");
  let target = file;
  if (/\.apk$/i.test(file)) {
    const { readFile } = await import("node:fs/promises");
    const { execFile } = await import("node:child_process");
    const { promisify } = await import("node:util");
    const buf = await readFile(file);
    if (buf.readUInt32LE(0) === 0x04034b50) {
      const zipDir = join(dir, "_apk");
      const fs = await import("node:fs/promises");
      await fs.mkdir(zipDir, { recursive: true });
      await promisify(execFile)("unzip", ["-o", "-j", file, "classes.dex", "-d", zipDir]);
      target = join(zipDir, "classes.dex");
    }
  }
  const r = await disassembleDex({ file: target, outputRoot: dir, maxMethods: num(flags["max-methods"]), classFilter: typeof flags["class-filter"] === "string" ? flags["class-filter"] : undefined });
  out({ file: r.file, bytes: r.bytes, methods: r.methods, disassembled: r.disassembled, sample: r.details.slice(0, 3), topStringXrefs: r.stringXrefs.filter(x => /^(?:https?:|str )/.test(x.str) || x.str.length > 8).slice(0, 20), artifacts: r.artifacts });
  return 0;
  } }),
  "x86-disasm": command({ usage: "x86-disasm <elf> <outdir>", desc: "x86 ELF instruction-level disassembly (capstone-wasm optional)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [file, dir] = positional as [string, string, ...string[]];
  
  const { disassembleX86 } = await import("../../domain/x86Disasm.js");
  const r = await disassembleX86({ file, outputRoot: dir, maxFunctions: num(flags["max-functions"]), maxInstrs: num(flags["max-instrs"]) });
  out({ file: r.file, engine: r.engine, arch: r.arch, degraded: r.degraded, reason: r.reason, bytes: r.bytes, functions: r.functions, disassembled: r.disassembled, calls: r.importsUsed.slice(0, 40), topFunctions: r.details.map(f => ({ name: f.name, address: f.address, size: f.size, instrs: f.instrs.length })), artifacts: r.artifacts });
  return 0;
  } }),

  "asar-unpack": command({ usage: "asar-unpack <app.asar> <outdir> [--list-only]", desc: "Electron asar extract + license-check localization", run: async (ctx) => {    const { positional, flags, out, num } = ctx;
  const [file, dir] = positional as [string, string, ...string[]];
  
  const { unpackAsar } = await import("../../domain/asarUnpack.js");
  const r = await unpackAsar({ asarPath: file, outputRoot: dir, listOnly: flags["list-only"] === true, maxFileBytes: num(flags["max-file"]), maxTotalBytes: num(flags["max-total"]) });
  out({ asar: r.asar, bytes: r.bytes, entryCount: r.entryCount, extracted: r.extracted, skipped: r.skipped, package: r.package, obfuscation: r.obfuscation, findings: r.findings, extractedRoot: r.extractedRoot, artifacts: r.artifacts });
  return r.findings.length ? 0 : 1;
  } }),

  "asar-patch": command({ usage: "asar-patch <app.asar> <out.asar> --patches-file F", desc: "asar text patch + repack (license-check crack)", run: async (ctx) => {    const { positional, flags, out, jobj } = ctx;
  const [src, dst] = positional as [string, string, ...string[]];
  
  const patches = await jobj<never[]>(flags, "patches");
  if (!patches) { console.error("missing --patches-file (array of {file,find,replace,regex?,nth?})"); return 2; }
  const { patchAsar } = await import("../../domain/asarPatch.js");
  const r = await patchAsar({ asarPath: src, outputPath: dst, patches });
  out(r);
  return 0;
  } }),

  "flutter-analyze": command({ usage: "flutter-analyze <app.apk|libapp.so> <outdir> [--pp-file blutter/pp.txt]", desc: "Flutter AOT static: domains/endpoints(host-paired)/keys(labeled|entropy)/signing hints/Dart version; real Object Pool via --pp-file", run: async (ctx) => {    const { positional, flags, out } = ctx;
  const [src, dir] = positional as [string, string, ...string[]];
  
  const { analyzeFlutter } = await import("../../domain/flutterAnalyze.js");
  const r = await analyzeFlutter({ apkOrSo: src, outputRoot: dir, ppFile: typeof flags["pp-file"] === "string" ? flags["pp-file"] : undefined });
  out({ input: r.input, libappBytes: r.libappBytes, dartVersion: r.dartVersion, extraction: r.extraction, poolStrings: r.poolStrings, counts: r.counts, domains: r.findings.filter((f) => f.kind === "domain").slice(0, 30), endpoints: r.endpoints.slice(0, 60), keys: r.findings.filter((f) => f.kind === "key").slice(0, 40), signing: r.signing, artifacts: r.artifacts });
  // 0 = at least one domain/route/key finding; 1 = parsed but nothing recognisable.
  return r.findings.some((f) => f.kind === "domain" || f.kind === "route" || f.kind === "key") ? 0 : 1;
  } }),
};
