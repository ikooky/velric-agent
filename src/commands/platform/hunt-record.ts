import { command } from "../../cli/shared.js";

export default command({ usage: "hunt-record <outdir> --record[-file] F", desc: "write host observations back (goals/facts/findings/assets)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const dir = positional[0];
const rec = await jobj<Record<string, unknown>>(flags, "record");
if (!dir || !rec) { console.error("usage: velric-agent hunt-record <outdir> --record[-file] F"); return 2; }
const { huntRecord } = await import("../../strategies/huntDriver.js");
const rec2 = rec as Omit<import("../../strategies/huntDriver.js").HuntRecordInput, "outputRoot">;
const r = await huntRecord({ ...rec2, outputRoot: dir }); // CLI positional wins over a stray key in the record; UsageError → command() → exit 2
out({ accepted: r.accepted, dropped: r.dropped, dropReasons: r.dropReasons, goalsMet: r.graph.goals.filter((x) => x.met).length, goalsTotal: r.graph.goals.length, facts: r.graph.facts.length, findings: r.graph.findings.length, assets: r.graph.assets.length });
return 0;
} });
