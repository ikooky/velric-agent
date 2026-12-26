import { command } from "../../cli/shared.js";

export default command({ usage: "mass-assign <recordRoot> <outdir>", desc: "mass-assignment sink probe (--fields a,b)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [recordRoot, dir] = positional as [string, string, ...string[]];

const { probeMassAssign } = await import("../../domain/massAssign.js");
const r = await probeMassAssign({
  recordRoot, outputRoot: dir,
  credential: typeof flags.credential === "string" ? flags.credential : undefined,
  exchangeIds: jarr(flags, "ids"),
  fields: jarr(flags, "fields"),
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  maxExchanges: num(flags.max),
  apply: flags.apply === true,
});
out({ probed: r.probed, sinks: r.sinks.map((o) => ({ url: o.url, field: o.field, verdict: o.verdict, note: o.note })), outcomes: r.outcomes, artifacts: r.artifacts });
return r.sinks.length ? 0 : 1;
} });
