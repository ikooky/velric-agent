import { command } from "../../cli/shared.js";
import { resolveHost } from "../../application/dns.js";

export default command({ usage: "dns-resolve <host> [...]", desc: "resolve A/AAAA/CNAME", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
if (positional.length === 0) { console.error("usage: velric-agent dns-resolve <host> [...]"); return 2; }
const results = [];
for (const host of positional) results.push(await resolveHost(host));
out({ results });
return 0;
} });
