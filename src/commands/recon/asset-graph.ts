import { command } from "../../cli/shared.js";

export default command({ usage: "asset-graph <dir> <action>", desc: "asset graph store", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy , oneOf} = ctx;
const [dir, action] = positional as [string, string, ...string[]];

const { AssetStore } = await import("../../domain/graphs.js");
const st = new AssetStore(dir);
await st.load();
if (action === "counts") { out(st.countsByType()); return 0; }
if (action === "query") { out(st.queryByType(oneOf("asset-graph <dir> query [type]", ["root_domain", "subdomain", "ip", "service", "app", "endpoint"], positional[2] ?? "subdomain")).slice(0, 300)); return 0; }
if (action === "upsert") { st.upsert({ type: oneOf("asset-graph <dir> upsert <type> <value>", ["root_domain", "subdomain", "ip", "service", "app", "endpoint"], positional[2]), value: positional[3] ?? "" }); await st.save(); out({ ok: true }); return 0; }
if (action === "upsert_url") { st.upsertUrl(positional[2] ?? ""); await st.save(); out({ ok: true }); return 0; }
console.error("unknown action"); return 2;
} });
