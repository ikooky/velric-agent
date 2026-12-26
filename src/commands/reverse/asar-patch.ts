import { command } from "../../cli/shared.js";

export default command({ usage: "asar-patch <app.asar> <out.asar> --patches-file F", desc: "asar text patch + repack (license-check crack)", run: async (ctx) => {    const { positional, flags, out, jobj } = ctx;
const [src, dst] = positional as [string, string, ...string[]];

const patches = await jobj<never[]>(flags, "patches");
if (!patches) { console.error("missing --patches-file (array of {file,find,replace,regex?,nth?})"); return 2; }
const { patchAsar } = await import("../../domain/asarPatch.js");
const r = await patchAsar({ asarPath: src, outputPath: dst, patches });
out(r);
return 0;
} });
