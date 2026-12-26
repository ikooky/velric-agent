import { command } from "../../cli/shared.js";

export default command({ usage: "waf-adapt <url> <payload> <outdir>", desc: "payload transport adaptation vs WAF (--in query|body|header|path)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, payload, dir] = positional as [string, string, string, ...string[]];

const { probeWafAdapt } = await import("../../domain/wafAdapt.js");
const p = flags.param;
const inWhere = flags.in;
const r = await probeWafAdapt({
  url, payload, outputRoot: dir,
  param: typeof p === "string" ? p : undefined,
  in: inWhere === "query" || inWhere === "body" || inWhere === "header" || inWhere === "path" ? inWhere : undefined,
  method: typeof flags.method === "string" ? flags.method : undefined,
  headers: await jobj<Record<string, string>>(flags, "headers"),
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  maxAttempts: num(flags["max-attempts"]),
});
out(r);
// hit = the payload was delivered past the WAF by some transport (null = every attempt blocked).
return r.deliveredBy !== null ? 0 : 1;
} });
