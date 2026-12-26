import { command } from "../../cli/shared.js";

export default command({ usage: "verb-matrix <outdir> --urls a,b [--allow-destructive]", desc: "HTTP verb override matrix probe (judged by core/verdict; mutating verbs only with --allow-destructive)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const dir = positional[0];
const urls = jarr(flags, "urls");
if (!dir || !urls) { console.error("usage: velric-agent verb-matrix <outdir> --urls a,b [--allow-destructive]"); return 2; }
const { probeVerbMatrix } = await import("../../domain/verbMatrix.js");
const r = await probeVerbMatrix({
  urls, outputRoot: dir,
  cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
  headers: await jobj<Record<string, string>>(flags, "headers"),
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  maxUrls: num(flags.max),
  allowDestructive: flags["allow-destructive"] === true,
});
out(r);
return r.verbGaps.length ? 0 : 1;
} });
