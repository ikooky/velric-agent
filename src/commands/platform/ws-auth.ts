import { command } from "../../cli/shared.js";

export default command({ usage: "ws-auth <wsUrl> <outdir>", desc: "WebSocket auth gap (anonymous upgrade, cross-origin, push; raw RFC6455)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeWsAuth } = await import("../../domain/wsAuth.js");
const strListW = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
const r = await probeWsAuth({ url, origins: strListW(flags.origins), outputRoot: dir, headers: await jobj<Record<string, string>>(flags, "headers"), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, anonymousAccepted: r.anonymousAccepted, crossOriginAccepted: r.crossOriginAccepted, pushWithoutAuth: r.pushWithoutAuth, cases: r.cases, artifacts: r.artifacts });
return r.anonymousAccepted || r.crossOriginAccepted || r.pushWithoutAuth ? 0 : 1;
} });
