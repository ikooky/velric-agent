import { command } from "../../cli/shared.js";
import { buildPermissionTree } from "../../application/permTreeService.js";

export default command({ usage: "perm-tree <jsdir> <outdir>", desc: "permission tree rebuild (--role NAME)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [jsDir, dir] = positional as [string, string, ...string[]];

out(
  await buildPermissionTree({
    jsDir,
    outputRoot: dir,
    role: typeof flags.role === "string" ? flags.role : undefined,
  }),
);
return 0;
} });
