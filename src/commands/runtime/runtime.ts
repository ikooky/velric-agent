import { command } from "../../cli/shared.js";
import { captureRuntime } from "../../application/runtime.js";
import { DEFAULT_HOOK_CONFIG } from "../../domain/preload.js";

export default command({ usage: "runtime <url> <outdir>", desc: "headless runtime capture (--chromium/--routes/--wait/--per-route/--api-pattern)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [base, dir] = positional as [string, string, ...string[]];

const strList = (v: string | boolean | undefined): string[] | undefined =>
  typeof v === "string" && v.trim() !== ""
    ? v.split(",").map((s) => s.trim()).filter(Boolean)
    : undefined;
out(
  await captureRuntime({
    baseUrl: base,
    outputRoot: dir,
    chromiumPath: typeof flags.chromium === "string" ? flags.chromium : undefined,
    proxy: await resolveProxy(flags),
    routes: strList(flags.routes),
    maxRoutes: num(flags["max-routes"]),
    waitMs: num(flags.wait),
    perRouteMs: num(flags["per-route"]),
    routeTimeoutMs: num(flags["route-timeout"]),
    headless: flags.headless === "false" ? false : undefined,
    hook: typeof flags["api-pattern"] === "string"
      ? { ...DEFAULT_HOOK_CONFIG, apiPattern: flags["api-pattern"] }
      : undefined,
  }),
);
return 0;
} });
