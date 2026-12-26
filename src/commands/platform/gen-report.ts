import { command } from "../../cli/shared.js";

export default command({ usage: "gen-report <report.json> <outdir>", desc: "findings markdown report", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [reportJson, dir] = positional as [string, string, ...string[]];

const { readFile } = await import("node:fs/promises");
const { generateReport } = await import("../../application/report.js");
const content = await readFile(reportJson, "utf8");
out(await generateReport({ reportJson: content, outputRoot: dir }));
return 0;
} });
