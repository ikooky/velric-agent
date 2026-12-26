import { command } from "../../cli/shared.js";

export default command({ usage: "runtime-config-leak <baseUrl> <outdir>", desc: "SPA runtime config leakage (config.js/.env, 20 paths, secret classes)", run: async (ctx) => {    const { positional, flags, out, num, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeConfigLeak } = await import("../../domain/configLeak.js");
const r = await probeConfigLeak({ baseUrl: url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ files: r.files.filter((f) => f.looksLikeConfig), secrets: r.secrets, artifacts: r.artifacts });
return r.secrets.length ? 0 : 1;
} });
