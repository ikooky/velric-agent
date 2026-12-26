import { command } from "../../cli/shared.js";

export default command({ usage: "admin-creds <baseUrl> <outdir> [--panels ids]", desc: "vendor default-credential takeover on admin panels (10 panels, marker-verified)", run: async (ctx) => {    const { positional, flags, out, num, jobj, jarr, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeAdminCreds } = await import("../../domain/adminCreds.js");
const r = await probeAdminCreds({ baseUrl: url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), panels: jarr(flags, "panels") });
out({ detected: r.detected, hits: r.hits, tried: r.tried, artifacts: r.artifacts });
return r.hits.length ? 0 : 1;
} });
