import { command } from "../../cli/shared.js";

export default command({ usage: "cred-brute <url> <outdir> --pairs-file F", desc: "credential spray (semantic classification)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];
const pairsFile = flags["pairs-file"];
if (typeof pairsFile !== "string") { console.error("usage: velric-agent cred-brute <url> <outdir> --pairs-file F"); return 2; }
const { probeCredBrute } = await import("../../domain/credBrute.js");
const { readFile: rf } = await import("node:fs/promises");
const pairs = JSON.parse(await rf(pairsFile, "utf8")) as { user: string; pass: string }[];
const r = await probeCredBrute({ url, bodyTemplate: String(flags["body-template"] ?? "{}"), pairs, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), delayMs: num(flags["delay-ms"]) });
out({ tried: r.tried, valid: r.valid.length, semantics: r.semantics, throttled: r.throttled, hits: r.valid.slice(0, 10), artifacts: r.artifacts });
return r.valid.length ? 0 : 1;
} });
