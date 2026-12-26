import { command } from "../../cli/shared.js";

export default command({ usage: "git-restore <baseUrl> <outdir>", desc: "rebuild source from leaked .git", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [base, dir] = positional as [string, string, ...string[]];

const { restoreGit } = await import("../../domain/gitRestore.js");
out(await restoreGit({ baseUrl: base, outputRoot: dir, proxy: await resolveProxy(flags) }));
return 0;
} });
