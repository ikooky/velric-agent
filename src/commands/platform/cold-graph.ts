import { command } from "../../cli/shared.js";

export default command({ usage: "cold-graph <dir> <action>", desc: "exploration graph compaction", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [dir, action] = positional as [string, string, ...string[]];

const { ExplorationGraph } = await import("../../domain/graphs.js");
const cg = await import("../../domain/coldGraph.js");
const g = new ExplorationGraph(dir);
await g.load();
const { stamps, round: prev } = await cg.loadStamps(dir);
const round = num(flags.round) ?? prev + 1;
if (action === "compact") {
  cg.touchLive(g, stamps, round - 1);
  const r = cg.compactGraph(g, stamps, round);
  await g.save(); await cg.saveStamps(dir, stamps, round);
  out({ digests: r.digests, folded: r.folded.length, rescued: r.rescued.length });
} else {
  const r = cg.expandDigest(g, positional[2] ?? "", stamps, round);
  await g.save(); await cg.saveStamps(dir, stamps, round);
  out(r);
}
return 0;
} });
