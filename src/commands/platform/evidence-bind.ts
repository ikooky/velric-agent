import { command, UsageError } from "../../cli/shared.js";

export default command({ usage: "evidence-bind <dir> <action>", desc: "evidence binding lifecycle", run: async (ctx) => {    const { positional, flags, out, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [dir, action] = positional as [string, string, ...string[]];
const USAGE = "evidence-bind <dir> <action> <findingId> <version|zipPath> <bindingId|refs|order>";
// a missing version is 0 (the domain's "fresh" value); anything but plain decimal digits ("abc", "",
// "1.5", "-1", "0x10") is a usage error — the domain compares versions with === and Number() would
// happily read "0x10" as 16
const ver = (i: number): number => { const raw = positional[i]; if (raw === undefined) return 0; if (!/^\d{1,15}$/.test(raw)) throw new UsageError(USAGE, `${JSON.stringify(raw)} is not a version number`); return Number(raw); };

const mod = await import("../../domain/evidenceBinding.js");
if (action === "get") { out(await mod.getBindings(dir, positional[2] ?? "")); return 0; }
if (action === "export") { out(await mod.exportBindings({ root: dir, findingId: positional[2] ?? "", zipPath: positional[3] ?? "evidence.zip" })); return 0; }
if (action === "bind") {
  const refs = JSON.parse(positional[4] ?? "[]");
  out(await mod.bindEvidence({ root: dir, findingId: positional[2] ?? "", expectedVersion: ver(3), refs }));
  return 0;
}
if (action === "reorder") {
  const order = JSON.parse(positional[4] ?? "[]");
  out(await mod.reorderBindings({ root: dir, findingId: positional[2] ?? "", expectedVersion: ver(3), order }));
  return 0;
}
if (action === "update" || action === "unbind") {
  const bindingId = positional[3] ?? "", expectedVersion = ver(4);
  if (action === "update") out(await mod.updateBinding({ root: dir, findingId: positional[2] ?? "", bindingId, expectedVersion }));
  else out(await mod.unbindEvidence({ root: dir, findingId: positional[2] ?? "", bindingId, expectedVersion }));
  return 0;
}
console.error("unknown action"); return 2;
} });
