import { join } from "node:path";
import { command } from "../../cli/shared.js";

export default command({ usage: "dex-disasm <file.dex|.apk> <outdir>", desc: "Dalvik bytecode disassembly (smali-level, string xrefs)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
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
} });
