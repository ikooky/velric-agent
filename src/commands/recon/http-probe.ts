import { command } from "../../cli/shared.js";
import { httpProbe } from "../../application/probe.js";

export default command({ usage: "http-probe <url>", desc: "probe one URL (status/title/hash)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const url = positional[0];
if (!url) { console.error("usage: velric-agent http-probe <url>"); return 2; }
out(
  await httpProbe({
    url,
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
  }),
);
return 0;
} });
