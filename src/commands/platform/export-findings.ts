import { command } from "../../cli/shared.js";

export default command({ usage: "export-findings <f> <dir> <fmt>", desc: "findings csv/json/md/sarif export", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [file, dir, fmt] = positional as [string, string, string, ...string[]];
if (!["csv", "json", "md-all", "sarif"].includes(fmt)) { console.error("usage: velric-agent export-findings <f> <dir> <fmt>"); return 2; }
const { readFile } = await import("node:fs/promises");
const { generateReportExports } = await import("../../application/report.js");
const rep = JSON.parse(await readFile(file, "utf8")) as { findings?: unknown[] };
const files = await generateReportExports({ outputRoot: dir, format: fmt as "csv" | "json" | "md-all" | "sarif", findings: (rep.findings ?? []) as never[] });
out({ files });
return 0;
} });
