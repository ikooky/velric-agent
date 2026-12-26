import { command } from "../../cli/shared.js";

export default command({ usage: "retest <dir> <action>", desc: "finding retest lifecycle", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [dir, action] = positional as [string, string, ...string[]];

const mod = await import("../../domain/retest.js");
if (action === "list") { out(await mod.listRetests(dir)); return 0; }
if (action === "run") {
  out(await mod.runRetest({ root: dir, findingId: positional[2] ?? "", proxy: await resolveProxy(flags) }));
  return 0;
}
if (action === "register") {
  const spec = JSON.parse(positional[3] ?? "{}");
  out(await mod.registerFinding({ root: dir, id: positional[2] ?? "", name: spec.name ?? positional[2], severity: spec.severity ?? "medium", poc: spec.poc, predicates: spec.predicates }));
  return 0;
}
console.error("unknown action"); return 2;
} });
