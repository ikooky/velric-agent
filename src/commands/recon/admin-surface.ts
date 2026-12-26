import { command } from "../../cli/shared.js";

export default command({ usage: "admin-surface <baseUrl> <outdir>", desc: "admin/panel surface map", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [baseUrl, dir] = positional as [string, string, ...string[]];

const { probeAdminSurface } = await import("../../domain/adminSurface.js");
const r = await probeAdminSurface({
  baseUrl, outputRoot: dir,
  cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
  headers: await jobj<Record<string, string>>(flags, "headers"),
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
});
out(r);
// found[] = verified product content; candidates[] are unverified (login wall etc.) and not a hit.
return r.found.length ? 0 : 1;
} });
