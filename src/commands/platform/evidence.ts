import { command } from "../../cli/shared.js";

export default command({ usage: "evidence <dir> <action>", desc: "evidence blob store", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [dir, action] = positional as [string, string, ...string[]];

const { EvidenceStore } = await import("../../domain/graphs.js");
const store = new EvidenceStore(dir);
await store.load();
if (action === "put") {
  const { readFile: rf } = await import("node:fs/promises");
  const blob = await store.put(await rf(positional[2] ?? ""), positional[3]);
  await store.save();
  out({ hash: blob.hash, bytes: blob.bytes });
  return 0;
}
if (action === "get") { const b = await store.get(positional[2] ?? ""); out({ found: b !== null, bytes: b?.length ?? 0 }); return 0; }
if (action === "list") { out(store.entries()); return 0; }
console.error("unknown action"); return 2;
} });
