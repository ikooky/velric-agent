import { command } from "../../cli/shared.js";

export default command({ usage: "entitlement-bypass <premiumUrl> <accountUrl> <outdir>", desc: "paywall enforcement test (anon/free/claim forgery)", run: async (ctx) => {    const { positional, flags, out, num, jobj, resolveProxy } = ctx;
const [premium, account, dir] = positional as [string, string, string, ...string[]];

const { probeEntitlementBypass } = await import("../../domain/entitlementBypass.js");
const r = await probeEntitlementBypass({ premiumUrl: premium, accountUrl: account, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ plan: r.plan, exploitable: r.exploitable, verdicts: r.verdicts, artifacts: r.artifacts });
return r.exploitable ? 0 : 1;
} });
