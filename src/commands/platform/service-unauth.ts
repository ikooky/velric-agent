import { command } from "../../cli/shared.js";

export default command({ usage: "service-unauth <host> <outdir> [--services ids] [--ports redis=N]", desc: "unauthenticated infra sweep (Redis/Docker/etcd/k8s/ES/prom/Nacos...)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, resolveProxy } = ctx;
const [host, dir] = positional as [string, string, ...string[]];

const { probeServiceUnauth } = await import("../../domain/serviceUnauth.js");
const ports = typeof flags.ports === "string"
  ? Object.fromEntries(flags.ports.split(",").map((kv) => { const [k, v] = kv.split("="); return [k ?? "", Number(v)]; }).filter(([k, v]) => k && Number.isFinite(v)))
  : undefined;
const r = await probeServiceUnauth({ host, outputRoot: dir, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), services: jarr(flags, "services"), ports });
out({ host: r.host, unauth: r.findings.filter((f) => f.state === "unauth-access"), authRequired: r.findings.filter((f) => f.state === "auth-required"), artifacts: r.artifacts });
return r.findings.some((f) => f.state === "unauth-access") ? 0 : 1;
} });
