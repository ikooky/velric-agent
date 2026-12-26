import { command } from "../../cli/shared.js";
import { spiderMpa } from "../../application/spider.js";

export default command({ usage: "spider <url> <outdir>", desc: "MPA crawl (--cookie/--max/--depth/--exclude)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [base, dir] = positional as [string, string, ...string[]];

out(
  await spiderMpa({
    baseUrl: base,
    outputRoot: dir,
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    proxy: await resolveProxy(flags),
    maxPages: num(flags.max),
    depth: num(flags.depth),
    exclude: typeof flags.exclude === "string" ? flags.exclude : undefined,
  }),
);
return 0;
} });
