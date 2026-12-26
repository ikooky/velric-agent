import { command } from "../../cli/shared.js";

export default command({ usage: "oob-confirm <url> <outdir> --payloads a,b", desc: "OOB callback confirmation (interactsh)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];
const payloads = jarr(flags, "payloads");
if (!payloads) { console.error("usage: velric-agent oob-confirm <url> <outdir> --payloads a,b"); return 2; }
const { probeOob } = await import("../../domain/oobConfirm.js");
const r = await probeOob({
  url, outputRoot: dir, payloads,
  positions: await jarrObj<{ param: string; in: "query" | "body" | "header" | "path" }>(flags, "positions"),
  method: typeof flags.method === "string" ? flags.method : undefined,
  body: typeof flags.body === "string" ? flags.body : undefined,
  rawBody: typeof flags["raw-body"] === "string" ? flags["raw-body"] : undefined,
  headers: await jobj<Record<string, string>>(flags, "headers"),
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  pollMs: num(flags.poll),
});
out(r);
return r.confirmed.length ? 0 : 1;
} });
