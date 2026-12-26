import { command } from "../../cli/shared.js";

export default command({ usage: "auto <seed> <outdir>", desc: "deterministic pipeline (checkpoint resume, --fresh)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [seed, dir] = positional as [string, string, ...string[]];

const { runAutoPipeline } = await import("../../application/auto.js");
out(
  await runAutoPipeline({
    seed,
    outputRoot: dir,
    chromiumPath: typeof flags.chromium === "string" ? flags.chromium : undefined,
    proxy: await resolveProxy(flags),
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    timeoutMs: num(flags.timeout),
    rps: num(flags.rps),
    skipRuntime: flags["skip-runtime"] === true,
    maxPages: num(flags["max-pages"]),
    resume: flags.fresh !== true,
  }),
);
return 0;
} });
