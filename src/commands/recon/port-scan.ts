import { command } from "../../cli/shared.js";

export default command({ usage: "port-scan <host> <outdir>", desc: "TCP top-ports scan (--ports/--timeout)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [host, dir] = positional as [string, string, ...string[]];

const ports = typeof flags.ports === "string" ? flags.ports.split(",").map((x) => Number(x.trim())).filter((n) => n > 0) : undefined;
const { scanPorts } = await import("../../domain/portScan.js");
const r = await scanPorts({ host, outputRoot: dir, ports, timeoutMs: num(flags.timeout), concurrency: num(flags.concurrency) });
out(r);
return r.open.length ? 0 : 1;
} });
