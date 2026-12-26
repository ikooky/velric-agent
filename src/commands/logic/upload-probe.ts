import { command } from "../../cli/shared.js";

export default command({ usage: "upload-probe <url> <outdir>", desc: "file-upload surface (11 vectors, exec-risk + stored URL)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeUpload } = await import("../../domain/uploadProbe.js");
const r = await probeUpload({ url, field: typeof flags.field === "string" ? flags.field : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, dangerous: r.dangerous.length, detail: r.dangerous.slice(0, 10), artifacts: r.artifacts });
return r.dangerous.length ? 0 : 1;
} });
