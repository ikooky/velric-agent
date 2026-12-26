import { join } from "node:path";
import { command } from "../../cli/shared.js";

export default command({ usage: "dex-analyze <file.dex|.apk> <outdir>", desc: "DEX static analysis (strings/classes/methods/URLs)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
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
} });
