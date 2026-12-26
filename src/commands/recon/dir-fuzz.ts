import { command } from "../../cli/shared.js";

export default command({ usage: "dir-fuzz <outdir> (--url URL [--wordlist-file F] | --preset sensitive|backups --base URL)", desc: "wordlist fuzzing", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const dir = positional[0];
const preset = flags.preset;
const base = typeof flags.base === "string" ? flags.base : undefined;
const url = typeof flags.url === "string" ? flags.url : undefined;
if (preset === "sensitive" || preset === "backups") {
  if (!dir || !base) {
    console.error(`usage: dir-fuzz <outdir> --preset ${preset} --base URL [--cookie STR]`);
    return 2;
  }
  if (preset === "sensitive") {
    const { probePaths } = await import("../../domain/pathProbe.js");
    const r = await probePaths({ baseUrl: base, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
    out(r);
    return r.found.length ? 0 : 1;
  } else {
    const { findBackups } = await import("../../domain/backupFind.js");
    const r = await findBackups({ baseUrl: base, outputRoot: dir, targets: jarr(flags, "targets"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), maxCandidates: num(flags.max) });
    out(r);
    return r.found.length ? 0 : 1;
  }
}
if (!dir || !url) { console.error("usage: velric-agent dir-fuzz <outdir> (--url URL [--wordlist-file F] | --preset sensitive|backups --base URL)"); return 2; }
const { dirFuzz } = await import("../../domain/dirFuzz.js");
const r = await dirFuzz({
  url, outputRoot: dir,
  wordlistFile: typeof flags["wordlist-file"] === "string" ? flags["wordlist-file"] : undefined,
  words: jarr(flags, "words"),
  extensions: jarr(flags, "extensions"),
  recursion: flags.recursion === true,
  recursionDepth: num(flags["recursion-depth"]),
  calibration: num(flags.calibration),
  matchStatus: (typeof flags["match-status"] === "string" ? flags["match-status"].split(",").map((x) => Number(x.trim())).filter((n) => n > 0) : undefined),
  filterSize: (typeof flags["filter-size"] === "string" ? flags["filter-size"].split(",").map((x) => Number(x.trim())).filter((n) => n >= 0) : undefined),
  cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
  headers: await jobj<Record<string, string>>(flags, "headers"),
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  maxWords: num(flags.max),
  delayMs: num(flags["delay-ms"]),
});
out(r);
return r.hits.length ? 0 : 1;
} });
