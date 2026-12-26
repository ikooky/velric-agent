import { command } from "../../cli/shared.js";

export default command({ usage: "screenshot <outdir> --urls a,b", desc: "headless screenshot capture (--cluster)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const dir = positional[0];
const urls = jarr(flags, "urls");
if (!dir || !urls) { console.error("usage: velric-agent screenshot <outdir> --urls a,b"); return 2; }
const { captureScreenshots } = await import("../../domain/screenshot.js");
out(await captureScreenshots({
  urls, outputRoot: dir,
  chromiumPath: typeof flags.chromium === "string" ? flags.chromium : undefined,
  concurrency: num(flags.concurrency),
  timeoutMs: num(flags.timeout),
  cluster: flags.cluster === true,
  proxy: await resolveProxy(flags),
}));
return 0;
} });
