import { join } from "node:path";
import { command, type Ctx } from "../shared.js";
import { mergeParamSamples } from "../../application/paramMerge.js";
import { buildPermissionTree } from "../../application/permTreeService.js";
import { captureRuntime } from "../../application/runtime.js";
import { DEFAULT_HOOK_CONFIG } from "../../domain/preload.js";

/** 运行时 — 浏览器与协议 */
export const RuntimeHandlers: Record<string, (ctx: Ctx) => Promise<number>> = {
  "runtime": command({ usage: "runtime <url> <outdir>", desc: "headless runtime capture (--chromium/--routes/--wait/--per-route/--api-pattern)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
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
  } }),
  "session-crawl": command({ usage: "session-crawl <baseUrl> <loginUrl> <user> <pass> <outdir>", desc: "authenticated crawl w/ relogin", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [baseUrl, loginUrl, user, pass, dir] = positional as [string, string, string, string, string, ...string[]];
  
  const { crawlSession } = await import("../../domain/sessionCrawl.js");
  const lm = flags["login-mode"];
  out(await crawlSession({
    baseUrl, loginUrl, username: user, password: pass, outputRoot: dir,
    loginMode: lm === "form" || lm === "json" ? lm : undefined,
    usernameField: typeof flags["user-field"] === "string" ? flags["user-field"] : undefined,
    passwordField: typeof flags["pass-field"] === "string" ? flags["pass-field"] : undefined,
    endpoints: jarr(flags, "endpoints"),
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxPages: num(flags["max-pages"]),
    maxRelogins: num(flags["max-relogins"]),
    headers: await jobj<Record<string, string>>(flags, "headers"),
    loggedInRegex: typeof flags["logged-in"] === "string" ? flags["logged-in"] : undefined,
    loggedOutRegex: typeof flags["logged-out"] === "string" ? flags["logged-out"] : undefined,
  }));
  return 0;
  } }),
  "perm-tree": command({ usage: "perm-tree <jsdir> <outdir>", desc: "permission tree rebuild (--role NAME)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [jsDir, dir] = positional as [string, string, ...string[]];
  
  out(
    await buildPermissionTree({
      jsDir,
      outputRoot: dir,
      role: typeof flags.role === "string" ? flags.role : undefined,
    }),
  );
  return 0;
  } }),
  "merge-params": command({ usage: "merge-params <samples.json> <outdir>", desc: "param matrix merge", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [samples, dir] = positional as [string, string, ...string[]];
  
  out(await mergeParamSamples({ samplesFile: samples, outputRoot: dir }));
  return 0;
  } }),
  "ws-schema": command({ usage: "ws-schema <runtime_api.json> <outdir>", desc: "WS message field schemas", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [runtimeFile, dir] = positional as [string, string, ...string[]];
  
  const { extractWsSchema } = await import("../../domain/wsSchema.js");
  out(await extractWsSchema({ runtimeFile, outputRoot: dir }));
  return 0;
  } }),
  "proto-decode": command({ usage: "proto-decode <hex|base64> <outdir>", desc: "protobuf heuristic decode", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [data, dir] = positional as [string, string, ...string[]];
  if ((flags.enc !== undefined && flags.enc !== "hex" && flags.enc !== "base64")) { console.error("usage: velric-agent proto-decode <hex|base64> <outdir>"); return 2; }
  const { decodeProtoHeuristic } = await import("../../domain/protoDecode.js");
  out(await decodeProtoHeuristic({ data, encoding: (flags.enc === "hex" ? "hex" : "base64") as "hex" | "base64", outputRoot: dir }));
  return 0;
  } }),
  "ws-origin-check": command({ usage: "ws-origin-check <wsUrl> <outdir>", desc: "WS cross-origin check (CSWSH)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [u, dir] = positional as [string, string, ...string[]];
  
  const { probeWsOrigin } = await import("../../domain/wsOrigin.js");
  const r = await probeWsOrigin({ url: u, outputRoot: dir });
  out(r);
  return r.vulnerable ? 0 : 1;
  } }),

  "hls-chain": command({ usage: "hls-chain <gateway-{PATH}|url> <playlistPath|url> <outdir> [--key-url U] [--token T] [--max-segments 2 | --all] [--no-probe-arbitrary]", desc: "HLS capability chain: playlist + key rotation + fMP4 init + segment decrypt (TS sync / fMP4 box verified); --all resumable full download + concat list", run: async (ctx) => {    const { positional, flags, out, num, resolveProxy } = ctx;
  const [gateway, path, dir] = positional as [string, string, string, ...string[]];
  
  const { extractHlsChain } = await import("../../domain/hlsChain.js");
  const gatewayT = gateway.includes("{PATH}") ? gateway : path.startsWith("http") ? "none" : gateway;
  const r = await extractHlsChain({ gatewayTemplate: gatewayT, playlistPathOrUrl: path, keyUrl: String(flags["key-url"] ?? path), outputRoot: dir, token: typeof flags.token === "string" ? flags.token : undefined, headers: undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), maxSegments: num(flags["max-segments"]), all: flags.all === true, probeArbitrary: flags["no-probe-arbitrary"] !== true });
  out({ playlistStatus: r.playlistStatus, container: r.container, segments: r.segments, durationSec: r.durationSec, encryption: r.encryption, keys: r.keys, keyCount: r.keyCount, keyBytes: r.keyBytes, keyStatus: r.keyStatus, init: r.init, decrypted: r.decrypted, arbitraryPathSigned: r.arbitraryPathSigned, segmentUrlSigned: r.segmentUrlSigned, concat: join(dir, "concat.txt"), artifacts: r.artifacts });
  // 0 = at least one segment decrypted and verified (TS sync / fMP4 box); 1 = ran, nothing verified.
  return r.decrypted.some((d) => d.syncOk) ? 0 : 1;
  } }),
};
