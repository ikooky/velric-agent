import { command } from "../../cli/shared.js";
import type { FindingView } from "../../domain/report.js";

export default command({ usage: "export-findings <f> <dir> <fmt>", desc: "findings csv/json/md/sarif export", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy , oneOf} = ctx;
const [file, dir, fmt] = positional as [string, string, string, ...string[]];
const { readFile } = await import("node:fs/promises");
const { generateReportExports } = await import("../../domain/report.js");
const format = oneOf("export-findings <f> <dir> <fmt>", ["csv", "json", "md-all", "sarif"], fmt); // usage before I/O
const rep = JSON.parse(await readFile(file, "utf8")) as { findings?: unknown[] };
const files = await generateReportExports({ outputRoot: dir, format, findings: (rep.findings ?? []) as FindingView[] }); // the file is host-written; every FindingView field is optional and the renderer stringifies
out({ files });
return 0;
} });
