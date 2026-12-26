import { command } from "../../cli/shared.js";

export default command({ usage: "authz-replay <recordRoot> <outdir> --roles[-file] JSON", desc: "authz differential replay (live-baseline verdicts)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [recordRoot, dir] = positional as [string, string, ...string[]];
const roles = await jobj<Record<string, string>>(flags, "roles");
if (!roles) { console.error("usage: velric-agent authz-replay <recordRoot> <outdir> --roles[-file] JSON"); return 2; }
const { replayAuthz } = await import("../../domain/authzReplay.js");
const r = await replayAuthz({
  recordRoot, outputRoot: dir, roles,
  roleHeaders: await jobj<Record<string, Record<string, string>>>(flags, "role-headers"),
  markers: await jobj<Record<string, string[]>>(flags, "markers"),
  // domain default is anonymous=true; only an explicit --anonymous=false turns it off
  anonymous: typeof flags.anonymous === "boolean" ? flags.anonymous : undefined,
  exchangeIds: jarr(flags, "ids"),
  methods: jarr(flags, "methods"),
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  maxExchanges: num(flags.max),
  denyFingerprints: jarr(flags, "deny-fingerprints"),
  readOnly: flags["read-only"] === true,
  apply: flags.apply === true,
});
out({ replayed: r.replayed, bypassed: r.bypassed.map((c) => ({ url: c.url, role: c.role, note: c.note })), enforced: r.enforced.length, unknown: r.unknown.length, artifacts: r.artifacts });
// Dry inventory (apply=false) is a listing, not a verdict: exit 0. With replay applied, 0 only when a bypass was proven.
// 0 only when a replay proved a bypass. Dry inventory (no --apply) is a listing: exit 1.
return flags.apply === true && r.bypassed.length > 0 ? 0 : 1;
} });
