import { command } from "../../cli/shared.js";

export default command({ usage: "replay-tamper <recordRoot> <outdir>", desc: "replay recorded exchanges with tamper rules (--rules-file, --apply)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [recordRoot, dir] = positional as [string, string, ...string[]];
const rules = await jarrObj<{ field: string; in: "body" | "query"; value: string | number | boolean | null; label?: string }>(flags, "rules");

const { replayTamper } = await import("../../domain/replayTamper.js");
const r = await replayTamper({
  recordRoot, outputRoot: dir,
  exchangeIds: jarr(flags, "ids"),
  rules: (rules ?? []).map((x) => ({ ...x, label: x.label ?? `${x.field}=${String(x.value)}` })),
  cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
  extraHeaders: await jobj<Record<string, string>>(flags, "headers"),
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  maxExchanges: num(flags.max),
  applyTamper: flags.apply === true,
});
out(r);
return r.accepted.length ? 0 : 1;
} });
