import { command } from "../../cli/shared.js";

export default command({ usage: "run-diff <oldDir> <newDir>", desc: "diff two recon runs (attack-surface monitoring)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [oldRoot, newRoot] = positional as [string, string, ...string[]];

const { runDiff } = await import("../../application/runDiff.js");
out(await runDiff({ oldRoot, newRoot }));
return 0;
} });
