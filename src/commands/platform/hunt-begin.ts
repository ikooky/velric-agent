import { command } from "../../cli/shared.js";

export default command({ usage: "hunt-begin <goal> <outdir>", desc: "open hunt loop (--max-rounds/--max-cost/--max-duration-min)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [goal, dir] = positional as [string, string, ...string[]];

const { huntBegin } = await import("../../application/huntDriver.js");
out(await huntBegin({ goal, outputRoot: dir, maxRounds: num(flags["max-rounds"]), maxCost: num(flags["max-cost"]), maxDurationMin: num(flags["max-duration-min"]) }));
return 0;
} });
