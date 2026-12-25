import { command, type Ctx } from "../shared.js";
import { harvestStatic } from "../../application/harvest.js";
import { spiderMpa } from "../../application/spider.js";

/** 内容 — 抓取与语料 */
export const ContentHandlers: Record<string, (ctx: Ctx) => Promise<number>> = {
  "harvest": command({ usage: "harvest <url> <outdir>", desc: "static SPA bundle harvest", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [base, dir] = positional as [string, string, ...string[]];
  
  out(
    await harvestStatic({
      baseUrl: base,
      outputRoot: dir,
      proxy: await resolveProxy(flags),
      cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
      timeoutMs: num(flags.timeout),
    }),
  );
  return 0;
  } }),
  "spider": command({ usage: "spider <url> <outdir>", desc: "MPA crawl (--cookie/--max/--depth/--exclude)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [base, dir] = positional as [string, string, ...string[]];
  
  out(
    await spiderMpa({
      baseUrl: base,
      outputRoot: dir,
      cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
      proxy: await resolveProxy(flags),
      maxPages: num(flags.max),
      depth: num(flags.depth),
      exclude: typeof flags.exclude === "string" ? flags.exclude : undefined,
    }),
  );
  return 0;
  } }),
  "extract-routes": command({ usage: "extract-routes <jsdir> <outdir>", desc: "routes from JS corpus", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [jsDir, dir] = positional as [string, string, ...string[]];
  
  const { readJsCorpus } = await import("../../application/harvest.js");
  const { writeArtifact } = await import("../../core/artifacts.js");
  const { classifyPaths, extractPathLiterals, extractRoutes } = await import(
    "../../domain/endpoints.js"
  );
  const corpus = await readJsCorpus(jsDir);
  if (corpus.length === 0) {
    console.error(`no .js files under ${jsDir}`);
    return 1;
  }
  const api = new Set<string>();
  const other = new Set<string>();
  const routes = new Set<string>();
  for (const f of corpus) {
    const c = classifyPaths(extractPathLiterals(f.text));
    for (const p of c.api) api.add(p);
    for (const p of c.other) other.add(p);
    for (const r of extractRoutes(f.text)) routes.add(r);
  }
  await writeArtifact(dir, "api_static.txt", [...api].sort().join("\n"));
  await writeArtifact(dir, "paths_other.txt", [...other].sort().join("\n"));
  await writeArtifact(dir, "routes.txt", [...routes].sort().join("\n"));
  out({ files: corpus.length, api: api.size, other: other.size, routes: routes.size });
  return 0;
  } }),
  "sourcemaps": command({ usage: "sourcemaps <jsDir> <outdir>", desc: "source-map leak detection (--base URL)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [dir, outDir] = positional as [string, string, ...string[]];
  
  const { detectSourceMaps } = await import("../../domain/sourcemap.js");
  out(await detectSourceMaps({ outputRoot: outDir, jsDir: dir, baseUrl: typeof flags.base === "string" ? flags.base : undefined, proxy: await resolveProxy(flags) }));
  return 0;
  } }),
  "deobfuscate": command({ usage: "deobfuscate <jsDir> <outdir>", desc: "JS corpus deobfuscation (--action analyze)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [jsDir, dir] = positional as [string, string, ...string[]];
  
  const action = flags.action;
  if (action === "analyze") {
    const { analyzeCorpus } = await import("../../domain/jsAnalyze.js");
    out(await analyzeCorpus({ jsDir, outputRoot: dir, maxFiles: num(flags["max-files"]), maxFileBytes: num(flags["max-file-bytes"]) }));
  } else {
    const { deobfuscateCorpus } = await import("../../domain/deobf.js");
    out(await deobfuscateCorpus({ jsDir, outputRoot: dir, maxFiles: num(flags["max-files"]), maxFileBytes: num(flags["max-file-bytes"]) }));
  }
  return 0;
  } }),
  "git-restore": command({ usage: "git-restore <baseUrl> <outdir>", desc: "rebuild source from leaked .git", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [base, dir] = positional as [string, string, ...string[]];
  
  const { restoreGit } = await import("../../domain/gitRestore.js");
  out(await restoreGit({ baseUrl: base, outputRoot: dir, proxy: await resolveProxy(flags) }));
  return 0;
  } }),
  "backup-unpack": command({ usage: "backup-unpack <urls.txt> <outdir>", desc: "dump unpack + secret scan", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [urlFile, dir] = positional as [string, string, ...string[]];
  
  const { readFile: rf } = await import("node:fs/promises");
  const urls = (await rf(urlFile, "utf8")).split("\n").map((l) => l.trim()).filter(Boolean);
  const { unpackBackups } = await import("../../domain/backupUnpack.js");
  out(await unpackBackups({ urls, outputRoot: dir, proxy: await resolveProxy(flags) }));
  return 0;
  } }),
  "sqlite-read": command({ usage: "sqlite-read <file.db> <outdir>", desc: "SQLite leak reader", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [f, dir] = positional as [string, string, ...string[]];
  
  const { readSqlite } = await import("../../domain/sqliteRead.js");
  out(await readSqlite({ file: f, outputRoot: dir }));
  return 0;
  } }),
  "archive-recover": command({ usage: "archive-recover <url> <outdir>", desc: "blocked-page archive recovery", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [u, dir] = positional as [string, string, ...string[]];
  
  const { recoverUrl } = await import("../../domain/archive.js");
  out(await recoverUrl({ url: u, outputRoot: dir, proxy: await resolveProxy(flags) }));
  return 0;
  } }),
  "url-refine": command({ usage: "url-refine <outdir> --urls a,b", desc: "URL dedupe/classify (--action classify, --fuzzy)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const dir = positional[0];
  const urls = jarr(flags, "urls") ?? (typeof flags["urls-file"] === "string" ? (await (await import("node:fs/promises")).readFile(flags["urls-file"], "utf8")).split("\n").map((l) => l.trim()).filter(Boolean) : undefined);
  if (!dir || !urls || urls.length === 0) { console.error("usage: velric-agent url-refine <outdir> --urls a,b"); return 2; }
  const { dedupeUrls, classifyUrls } = await import("../../domain/urlRefine.js");
  const { writeFile: wf, mkdir: mk } = await import("node:fs/promises");
  await mk(dir, { recursive: true });
  const { join } = await import("node:path");
  if (flags.action === "classify") {
    const r = classifyUrls(urls);
    const bodyStr = JSON.stringify(r, null, 2);
    const path = join(dir, "classified_urls.json");
    await wf(path, bodyStr, "utf8");
    out({ ...r, artifacts: [{ path, bytes: Buffer.byteLength(bodyStr) }] });
  } else {
    const r = dedupeUrls({ urls, keepStatic: flags["keep-static"] === true, keepContent: flags["keep-content"] === true, fuzzy: flags.fuzzy === true, whitelist: jarr(flags, "whitelist"), params: flags.params === "has" || flags.params === "none" ? flags.params : undefined });
    const bodyStr = JSON.stringify(r, null, 2);
    const path = join(dir, "deduped_urls.json");
    await wf(path, bodyStr, "utf8");
    out({ ...r, artifacts: [{ path, bytes: Buffer.byteLength(bodyStr) }] });
  }
  return 0;
  } }),
  "screenshot": command({ usage: "screenshot <outdir> --urls a,b", desc: "headless screenshot capture (--cluster)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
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
  } }),
  "traffic-recorder": command({ usage: "traffic-recorder <outdir>", desc: "traffic recording proxy", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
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
  } }),
  "traffic-query": command({ usage: "traffic-query <dir> <action>", desc: "traffic search/get", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [dir, action] = positional as [string, string, ...string[]];
  
  const mod = await import("../../domain/trafficRecorder.js");
  if (action === "get") { out(await mod.getTraffic({ outputRoot: dir, id: positional[2] ?? "" })); return 0; }
  out(await mod.searchTraffic({ outputRoot: dir, host: typeof flags.host === "string" ? flags.host : undefined, status: num(flags.status), method: typeof flags.method === "string" ? flags.method : undefined, text: typeof flags.text === "string" ? flags.text : undefined, page: num(flags.page), pageSize: num(flags.pageSize) }));
  return 0;
  } }),

  "envelope-break": command({ usage: "envelope-break <envelope.json|inline> <outdir> --keys k1,k2 | --keys-file F | --keys-from-bundle D [--scheme all|name,…]", desc: "encrypted response envelope breaker (bundle-key candidates) (6 built-in derivation schemes)", run: async (ctx) => {    const { positional, flags, out, jarr, jarrObj } = ctx;
  const [responseArg, dir] = positional as [string, string, ...string[]];
  
  const inline = (await jarrObj<string>(flags, "keys")) ?? [];
  let keys = inline;
  // Candidate keys straight out of a harvested bundle (file or directory of .js).
  const bundleRef = flags["keys-from-bundle"];
  if (typeof bundleRef === "string" && bundleRef !== "") {
    const { readFile, readdir, stat } = await import("node:fs/promises");
    const { join } = await import("node:path");
    const { harvestBundleKeys } = await import("../../domain/envelopeBreak.js");
    const files = (await stat(bundleRef)).isDirectory() ? (await readdir(bundleRef)).filter((f) => f.endsWith(".js")).map((f) => join(bundleRef, f)) : [bundleRef];
    const harvested = new Set<string>(inline);
    for (const f of files) for (const k of harvestBundleKeys(await readFile(f, "utf8")).keys) harvested.add(k);
    keys = [...harvested];
  }
  if (keys.length === 0) { console.error("no candidate keys: pass --keys k1,k2, --keys-file F or --keys-from-bundle <jsFileOrDir>"); return 2; }
  const { crackEnvelope } = await import("../../domain/envelopeBreak.js");
  const r = await crackEnvelope({ response: responseArg, outputRoot: dir, keys, schemes: jarr(flags, "scheme")?.[0] === "all" || !jarr(flags, "scheme") ? undefined : jarr(flags, "scheme") });
  out({ cracked: r.cracked, keyUsed: r.keyUsed, scheme: r.scheme, plaintextPrefix: r.plaintextPrefix, parsed: r.parsed, tried: r.tried, artifacts: r.artifacts });
  return r.cracked ? 0 : 1;
  } }),
};
