import { command } from "../../cli/shared.js";

export default command({ usage: "value-abuse <url> <outdir> --body-template T", desc: "business-logic value abuse (negative/overflow, read-back persistence)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeValueAbuse } = await import("../../domain/valueAbuse.js");
const r = await probeValueAbuse({ url, bodyTemplate: String(flags["body-template"] ?? "{}"), fields: typeof flags.fields === "string" ? flags.fields.split(",") : undefined, verifyUrl: typeof flags["verify-url"] === "string" ? flags["verify-url"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, confirmed: r.confirmed.length, leads: r.leads.length, detail: [...r.confirmed.slice(0, 10), ...r.leads.slice(0, 10)], artifacts: r.artifacts });
return r.confirmed.length ? 0 : 1; // leads are unverified; only confirmed counts
} });
