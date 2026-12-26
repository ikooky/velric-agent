import { command } from "../../cli/shared.js";

export default command({ usage: "backup-unpack <urls.txt> <outdir>", desc: "dump unpack + secret scan", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [urlFile, dir] = positional as [string, string, ...string[]];

const { readFile: rf } = await import("node:fs/promises");
const urls = (await rf(urlFile, "utf8")).split("\n").map((l) => l.trim()).filter(Boolean);
const { unpackBackups } = await import("../../domain/backupUnpack.js");
out(await unpackBackups({ urls, outputRoot: dir, proxy: await resolveProxy(flags) }));
return 0;
} });
