import { command } from "../../cli/shared.js";

export default command({ usage: "save-evidence <items.json> <outdir>", desc: "content-addressed evidence blobs", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [inFile, dir] = positional as [string, string, ...string[]];

const { readFile } = await import("node:fs/promises");
const { saveEvidence } = await import("../../application/evidence.js");
const items = JSON.parse(await readFile(inFile, "utf8")) as {
  source: string; label?: string; content: string;
}[];
out(await saveEvidence({ outputRoot: dir, items }));
return 0;
} });
