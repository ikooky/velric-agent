import { command } from "../../cli/shared.js";

export default command({ usage: "auto-batch <seeds.txt> <outdir>", desc: "batch pipeline + summary (--notify URL)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [seedsFile, dir] = positional as [string, string, ...string[]];

const { runBatch } = await import("../../application/batch.js");
out(await runBatch({
  seedsFile, outputRoot: dir,
  chromiumPath: typeof flags.chromium === "string" ? flags.chromium : undefined,
  proxy: await resolveProxy(flags),
  cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
  skipRuntime: flags["skip-runtime"] === true,
  notifyWebhook: typeof flags.notify === "string" ? flags.notify : undefined,
}));
return 0;
} });
