import { command } from "../../cli/shared.js";

export default command({ usage: "idor-deep <outdir> --endpoints[-file] JSON", desc: "three-reference IDOR oracle probing (--write for write-IDOR)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const dir = positional[0];
const endpoints = await jarrObj<{ method: string; path: string; fields: { name: string; in: string }[] }>(flags, "endpoints");
if (!dir || !endpoints) { console.error("usage: velric-agent idor-deep <outdir> --endpoints[-file] JSON"); return 2; }
const { probeIdorDeep } = await import("../../domain/idorDeep.js");
const r = await probeIdorDeep({
  endpoints, outputRoot: dir,
  baseUrl: typeof flags.base === "string" ? flags.base : undefined,
  cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
  headers: await jobj<Record<string, string>>(flags, "headers"),
  writeMode: flags["write"] === true,
  writePayload: await jobj<Record<string, unknown>>(flags, "write-payload"),
  writeMethod: typeof flags["write-method"] === "string" ? flags["write-method"] : undefined,
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  maxTargets: num(flags["max-targets"]),
  objectIds: jarr(flags, "ids"),
});
out(r);
// hit = any candidate judged idor-* (suspect / confirmed / confirmed-identity / confirmed-write).
return r.candidates.some((c) => c.verdict.startsWith("idor-")) ? 0 : 1;
} });
