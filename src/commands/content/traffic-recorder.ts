import { command } from "../../cli/shared.js";

export default command({ usage: "traffic-recorder <outdir>", desc: "traffic recording proxy", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [dir] = positional as [string, ...string[]];

const { TrafficRecorder } = await import("../../domain/trafficRecorder.js");
const rec = new TrafficRecorder({ outputRoot: dir, port: num(flags.port), upstreamProxy: typeof flags.upstream === "string" ? flags.upstream : undefined, maxExchanges: num(flags.max), mitm: flags.mitm === true });
const port = await rec.start(num(flags.port) || 0);
console.error(`recorder listening on 127.0.0.1:${port}`);
// Ctrl-C must flush and release the port so rec.stop() stays
// reachable.
const stopped = new Promise<void>((resolve) => {
  const stop = (): void => { void rec.stop().finally(resolve); };
  process.once("SIGINT", stop);
  process.once("SIGTERM", stop);
});
if (flags.daemon) {
  const secs = num(flags.seconds) || 3600;
  await new Promise((r) => setTimeout(r, secs * 1000));
  await rec.stop();
} else {
  console.error("press Ctrl-C to stop; exchanges: " + rec.getExchanges().length);
  await stopped;
}
return 0;
} });
