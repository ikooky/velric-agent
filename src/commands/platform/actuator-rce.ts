import { command } from "../../cli/shared.js";

export default command({ usage: "actuator-rce <baseUrl> <outdir> [--shutdown]", desc: "Jolokia sysprops/env-write/sessions/heap tokens", run: async (ctx) => {    const { positional, flags, out, num, jobj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { exploitActuator } = await import("../../domain/actuatorRce.js");
const r = await exploitActuator({ baseUrl: url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), maxHeapBytes: num(flags["max-heap"]), shutdown: flags.shutdown === true });
out({ base: r.base, actions: r.actions, loot: r.loot, artifacts: r.artifacts });
return r.actions.length ? 0 : 1;
} });
