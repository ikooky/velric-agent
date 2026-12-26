import { command } from "../../cli/shared.js";

export default command({ usage: "flutter-analyze <app.apk|libapp.so> <outdir> [--pp-file blutter/pp.txt]", desc: "Flutter AOT static: domains/endpoints(host-paired)/keys(labeled|entropy)/signing hints/Dart version; real Object Pool via --pp-file", run: async (ctx) => {    const { positional, flags, out } = ctx;
const [src, dir] = positional as [string, string, ...string[]];

const { analyzeFlutter } = await import("../../domain/flutterAnalyze.js");
const r = await analyzeFlutter({ apkOrSo: src, outputRoot: dir, ppFile: typeof flags["pp-file"] === "string" ? flags["pp-file"] : undefined });
out({ input: r.input, libappBytes: r.libappBytes, dartVersion: r.dartVersion, extraction: r.extraction, poolStrings: r.poolStrings, counts: r.counts, domains: r.findings.filter((f) => f.kind === "domain").slice(0, 30), endpoints: r.endpoints.slice(0, 60), keys: r.findings.filter((f) => f.kind === "key").slice(0, 40), signing: r.signing, artifacts: r.artifacts });
// 0 = at least one domain/route/key finding; 1 = parsed but nothing recognisable.
return r.findings.some((f) => f.kind === "domain" || f.kind === "route" || f.kind === "key") ? 0 : 1;
} });
