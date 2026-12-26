import { command } from "../../cli/shared.js";

export default command({ usage: "asset-graph <dir> <action>", desc: "asset graph store", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [dir, action] = positional as [string, string, ...string[]];

const { AssetStore } = await import("../../domain/graphs.js");
const st = new AssetStore(dir);
await st.load();
if (action === "counts") { out(st.countsByType()); return 0; }
if (action === "query") { out(st.queryByType((positional[2] ?? "subdomain") as never).slice(0, 300)); return 0; }
if (action === "upsert") { st.upsert({ type: positional[2] as never, value: positional[3] ?? "" }); await st.save(); out({ ok: true }); return 0; }
if (action === "upsert_url") { st.upsertUrl(positional[2] ?? ""); await st.save(); out({ ok: true }); return 0; }
console.error("unknown action"); return 2;
} });
