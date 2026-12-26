import { command } from "../../cli/shared.js";

export default command({ usage: "mine-params <outdir> (--url URL | --remove-diff --merged F --base URL)", desc: "hidden param mining (bucket bisection / remove-diff)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const dir = positional[0];
const mergedFile = typeof flags.merged === "string" ? flags.merged : undefined;
const url = typeof flags.url === "string" ? flags.url : undefined;
if (!dir || (!mergedFile && !url)) { console.error("usage: velric-agent mine-params <outdir> (--url URL | --remove-diff --merged F --base URL)"); return 2; }
if (flags["remove-diff"] === true) {
  if (!mergedFile) { console.error("--remove-diff requires --merged"); return 2; }
  const { probeParams } = await import("../../application/paramProbe.js");
  out(await probeParams({ mergedFile, outputRoot: dir, baseUrl: typeof flags.base === "string" ? flags.base : undefined, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), maxEndpoints: num(flags["max-endpoints"]) }));
  return 0;
}
if (!url) { console.error("--url required for name-guess"); return 2; }
const { mineHiddenParams } = await import("../../domain/hiddenParams.js");
const inWhere = flags.in;
const r = await mineHiddenParams({
  url, outputRoot: dir,
  in: inWhere === "query" || inWhere === "cookie" || inWhere === "header" ? inWhere : undefined,
  words: jarr(flags, "words"),
  learn: flags.learn === true,
  method: typeof flags.method === "string" ? flags.method : undefined,
  body: typeof flags.body === "string" ? flags.body : undefined,
  headers: await jobj<Record<string, string>>(flags, "headers"),
  cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  maxWords: num(flags["max-words"]),
  bucketSize: num(flags.bucket),
});
out(r);
return r.found.length ? 0 : 1;
} });
