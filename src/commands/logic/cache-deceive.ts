import { command } from "../../cli/shared.js";

export default command({ usage: "cache-deceive <baseUrl> <outdir> --private-path /api/me", desc: "web cache deception + unkeyed header poisoning", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeCache } = await import("../../domain/cacheDeceive.js");
const r = await probeCache({ baseUrl: url, privatePath: typeof flags["private-path"] === "string" ? flags["private-path"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, deceptionSuspects: r.deceptionSuspects.length, poisonSurface: r.poisonSurface, artifacts: r.artifacts });
return r.deceptionSuspects.length || r.poisonSurface.length ? 0 : 1; // deception or unkeyed-header reflection
} });
