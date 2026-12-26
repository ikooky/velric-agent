import { command } from "../../cli/shared.js";

export default command({ usage: "exploration-graph <dir> <action>", desc: "exploration lineage graph", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [dir, action] = positional as [string, string, ...string[]];

const { ExplorationGraph } = await import("../../domain/graphs.js");
const g = new ExplorationGraph(dir);
await g.load();
if (action === "overview") { out(g.overview()); return 0; }
if (action === "add_node") { const n = g.addNode(positional[2] as never, positional[3] ?? ""); await g.save(); out({ id: n.id }); return 0; }
if (action === "add_edge") { g.addEdge(positional[2] ?? "", positional[3] as never, positional[4] ?? ""); await g.save(); out({ ok: true }); return 0; }
if (action === "anchor") { g.anchor(positional[2] ?? "", positional[3] ?? ""); await g.save(); out({ ok: true }); return 0; }
if (action === "lineage") { out(g.lineage(positional[2] ?? "")); return 0; }
if (action === "set_state") { g.setState(positional[2] ?? "", positional[3] as never); await g.save(); out({ ok: true }); return 0; }
console.error("unknown action"); return 2;
} });
