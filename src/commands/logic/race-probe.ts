import { command } from "../../cli/shared.js";

export default command({ usage: "race-probe <url> <outdir>", desc: "TOCTOU race (concurrent mutation + read-back divergence)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeRace } = await import("../../domain/raceProbe.js");
const r = await probeRace({ url, method: typeof flags.method === "string" ? flags.method : undefined, body: typeof flags.body === "string" ? flags.body : undefined, verifyUrl: typeof flags["verify-url"] === "string" ? flags["verify-url"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), concurrency: num(flags.concurrency), rounds: num(flags.rounds) });
out({ fired: r.fired, admitted: r.admitted, rejected: r.rejected, distinctBodies: r.distinctSuccessBodies, raceSuspected: r.raceSuspected, evidence: r.evidence, rounds: r.rounds, stateChanged: r.verifyBefore !== r.verifyAfter, artifacts: r.artifacts });
return r.raceSuspected ? 0 : 1;
} });
