import { command } from "../../cli/shared.js";

export default command({ usage: "app-api <outdir> --calls-file F", desc: "replay app signed-request protocol (header/query/body placement, hmac/md5/sha, JSON/template material + response envelope decrypt)", run: async (ctx) => {    const { positional, flags, out, jobj, resolveProxy } = ctx;
const [dir] = positional as [string, ...string[]];
const calls = await jobj<never[]>(flags, "calls");
if (!calls) { console.error("usage: velric-agent app-api <outdir> --calls-file F"); return 2; }
const { callAppApi } = await import("../../domain/appApi.js");
const r = await callAppApi({ calls, outputRoot: dir, proxy: await resolveProxy(flags), timeoutMs: Number(flags.timeout) || undefined });
out({ results: r.results.map((x) => ({ name: x.name, status: x.status, ms: x.ms, decrypted: x.decrypted, decryptError: x.decryptError })), artifacts: r.artifacts });
// 0 = every call answered 2xx; 1 = ran but at least one call failed.
return r.results.every((x) => x.status >= 200 && x.status < 300) ? 0 : 1;
} });
