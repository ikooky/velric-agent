import { command } from "../../cli/shared.js";

export default command({ usage: "header-bypass <outdir> --urls a,b", desc: "auth-header bypass variants (X-Original-URL etc.)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const dir = positional[0];
const urls = jarr(flags, "urls");
if (!dir || !urls) { console.error("usage: velric-agent header-bypass <outdir> --urls a,b"); return 2; }
const { probeHeaderBypass } = await import("../../domain/headerBypass.js");
const r = await probeHeaderBypass({
  urls, outputRoot: dir,
  cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
  headers: await jobj<Record<string, string>>(flags, "headers"),
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  maxUrls: num(flags.max),
});
out(r);
return r.bypasses.length ? 0 : 1;
} });
