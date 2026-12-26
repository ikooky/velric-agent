import { command } from "../../cli/shared.js";

export default command({ usage: "subdomain-alter <domain> <outdir> --hosts a,b", desc: "alteration-based subdomain generation (+ --resolve)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [domain, dir] = positional as [string, string, ...string[]];
const hosts = jarr(flags, "hosts");
if (!hosts) { console.error("usage: velric-agent subdomain-alter <domain> <outdir> --hosts a,b"); return 2; }
const { alterSubdomains } = await import("../../domain/subdomainAlter.js");
const r = await alterSubdomains({
  hosts, domain,
  resolve: flags.resolve === true,
  maxCandidates: num(flags["max-candidates"]),
  nameservers: jarr(flags, "nameservers"),
  concurrency: num(flags.concurrency),
});
const { writeFile: wf, mkdir: mk } = await import("node:fs/promises");
await mk(dir, { recursive: true });
const { join } = await import("node:path");
const bodyStr = JSON.stringify({ generated: r.generated, resolved: r.resolved, samples: r.samples }, null, 2);
const path = join(dir, "subdomain_alterations.json");
await wf(path, bodyStr, "utf8");
out({ generated: r.generated, resolved: r.resolved, artifacts: [{ path, bytes: Buffer.byteLength(bodyStr) }] });
return 0;
} });
