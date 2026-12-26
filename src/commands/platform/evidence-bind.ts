import { command } from "../../cli/shared.js";

export default command({ usage: "evidence-bind <dir> <action>", desc: "evidence binding lifecycle", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [dir, action] = positional as [string, string, ...string[]];

const mod = await import("../../domain/evidenceBinding.js");
if (action === "get") { out(await mod.getBindings(dir, positional[2] ?? "")); return 0; }
if (action === "export") { out(await mod.exportBindings({ root: dir, findingId: positional[2] ?? "", zipPath: positional[3] ?? "evidence.zip" })); return 0; }
if (action === "bind") {
  const refs = JSON.parse(positional[4] ?? "[]");
  out(await mod.bindEvidence({ root: dir, findingId: positional[2] ?? "", expectedVersion: Number(positional[3] ?? 0), refs }));
  return 0;
}
if (action === "reorder") {
  const order = JSON.parse(positional[4] ?? "[]");
  out(await mod.reorderBindings({ root: dir, findingId: positional[2] ?? "", expectedVersion: Number(positional[3] ?? 0), order }));
  return 0;
}
if (action === "update" || action === "unbind") {
  const fn = action === "update" ? mod.updateBinding : mod.unbindEvidence;
  out(await fn({ root: dir, findingId: positional[2] ?? "", bindingId: positional[3] ?? "", expectedVersion: Number(positional[4] ?? 0) } as never));
  return 0;
}
console.error("unknown action"); return 2;
} });
