import { command, type Ctx } from "../shared.js";
import { resolveHost } from "../../application/dns.js";
import { httpProbe } from "../../application/probe.js";

/** 侦察 — 资产与面测绘 */
export const ReconHandlers: Record<string, (ctx: Ctx) => Promise<number>> = {
  "subdomains": command({ usage: "subdomains <domain> <outdir>", desc: "subdomain enum (crt.sh + CNAME + wordlist)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [domain, dir] = positional as [string, string, ...string[]];
  
  const { discoverSubdomains } = await import("../../domain/subdomains.js");
  let wl: string[] | undefined;
  if (typeof flags.wordlist === "string" && flags.wordlist.trim() !== "") {
    try {
      const t = await (await import("node:fs/promises")).readFile(flags.wordlist, "utf8");
      wl = t.split("\n").map((l) => l.trim()).filter((l) => l !== "" && !l.startsWith("#"));
    } catch (err) {
      // A requested-but-unreadable wordlist must be loud, not a silent
      // empty brute pass the user believes ran.
      console.error(`wordlist unreadable (${(err as Error).message}) — falling back to built-in prefixes`);
    }
  }
  out(await discoverSubdomains({ domain, outputRoot: dir, proxy: await resolveProxy(flags), wordlist: await wl }));
  return 0;
  } }),
  "subdomain-alter": command({ usage: "subdomain-alter <domain> <outdir> --hosts a,b", desc: "alteration-based subdomain generation (+ --resolve)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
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
  } }),
  "port-scan": command({ usage: "port-scan <host> <outdir>", desc: "TCP top-ports scan (--ports/--timeout)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [host, dir] = positional as [string, string, ...string[]];
  
  const ports = typeof flags.ports === "string" ? flags.ports.split(",").map((x) => Number(x.trim())).filter((n) => n > 0) : undefined;
  const { scanPorts } = await import("../../domain/portScan.js");
  const r = await scanPorts({ host, outputRoot: dir, ports, timeoutMs: num(flags.timeout), concurrency: num(flags.concurrency) });
  out(r);
  return r.open.length ? 0 : 1;
  } }),
  "dns-resolve": command({ usage: "dns-resolve <host> [...]", desc: "resolve A/AAAA/CNAME", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  if (positional.length === 0) { console.error("usage: velric-agent dns-resolve <host> [...]"); return 2; }
  const results = [];
  for (const host of positional) results.push(await resolveHost(host));
  out({ results });
  return 0;
  } }),
  "http-probe": command({ usage: "http-probe <url>", desc: "probe one URL (status/title/hash)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const url = positional[0];
  if (!url) { console.error("usage: velric-agent http-probe <url>"); return 2; }
  out(
    await httpProbe({
      url,
      cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
      proxy: await resolveProxy(flags),
      timeoutMs: num(flags.timeout),
    }),
  );
  return 0;
  } }),
  "enrich": command({ usage: "enrich <seed...> --out DIR", desc: "asset graph from seeds (DNS+HTTP)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const seeds = positional.filter((p) => !p.startsWith("-"));
  const dir = typeof flags.out === "string" ? flags.out : undefined;
  if (seeds.length === 0 || !dir) { console.error("usage: velric-agent enrich <seed...> --out DIR"); return 2; }
  const { enrichAssets } = await import("../../application/enrich.js");
  out(
    await enrichAssets({
      seeds,
      outputRoot: dir,
      proxy: await resolveProxy(flags),
      cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
      timeoutMs: num(flags.timeout),
      http: flags["no-http"] !== true,
    }),
  );
  return 0;
  } }),
  "wayback": command({ usage: "wayback <domain> <outdir>", desc: "historical URLs from web.archive.org", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [target, dir] = positional as [string, string, ...string[]];
  
  const { fetchWayback } = await import("../../domain/sourcemap.js");
  out(await fetchWayback({ target, outputRoot: dir, maxUrls: num(flags.max), proxy: await resolveProxy(flags) }));
  return 0;
  } }),
  "fingerprint": command({ usage: "fingerprint <baseUrl> <outdir>", desc: "WAF/CDN id + method enum + cookie audit", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [base, dir] = positional as [string, string, ...string[]];
  
  const { fingerprint } = await import("../../domain/fingerprint.js");
  out(await fingerprint({ baseUrl: base, outputRoot: dir, proxy: await resolveProxy(flags) }));
  return 0;
  } }),
  "paths": command({ usage: "paths <baseUrl> <outdir>", desc: "sensitive paths w/ soft-404 calibration", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [base, dir] = positional as [string, string, ...string[]];
  
  const { probePaths } = await import("../../domain/pathProbe.js");
  const r = await probePaths({ baseUrl: base, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags) });
  out(r);
  return r.found.length ? 0 : 1;
  } }),
  "dir-fuzz": command({ usage: "dir-fuzz <outdir> (--url URL [--wordlist-file F] | --preset sensitive|backups --base URL)", desc: "wordlist fuzzing", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const dir = positional[0];
  const preset = flags.preset;
  const base = typeof flags.base === "string" ? flags.base : undefined;
  const url = typeof flags.url === "string" ? flags.url : undefined;
  if (preset === "sensitive" || preset === "backups") {
    if (!dir || !base) {
      console.error(`usage: dir-fuzz <outdir> --preset ${preset} --base URL [--cookie STR]`);
      return 2;
    }
    if (preset === "sensitive") {
      const { probePaths } = await import("../../domain/pathProbe.js");
      const r = await probePaths({ baseUrl: base, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
      out(r);
      return r.found.length ? 0 : 1;
    } else {
      const { findBackups } = await import("../../domain/backupFind.js");
      const r = await findBackups({ baseUrl: base, outputRoot: dir, targets: jarr(flags, "targets"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), maxCandidates: num(flags.max) });
      out(r);
      return r.found.length ? 0 : 1;
    }
  }
  if (!dir || !url) { console.error("usage: velric-agent dir-fuzz <outdir> (--url URL [--wordlist-file F] | --preset sensitive|backups --base URL)"); return 2; }
  const { dirFuzz } = await import("../../domain/dirFuzz.js");
  const r = await dirFuzz({
    url, outputRoot: dir,
    wordlistFile: typeof flags["wordlist-file"] === "string" ? flags["wordlist-file"] : undefined,
    words: jarr(flags, "words"),
    extensions: jarr(flags, "extensions"),
    recursion: flags.recursion === true,
    recursionDepth: num(flags["recursion-depth"]),
    calibration: num(flags.calibration),
    matchStatus: (typeof flags["match-status"] === "string" ? flags["match-status"].split(",").map((x) => Number(x.trim())).filter((n) => n > 0) : undefined),
    filterSize: (typeof flags["filter-size"] === "string" ? flags["filter-size"].split(",").map((x) => Number(x.trim())).filter((n) => n >= 0) : undefined),
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    headers: await jobj<Record<string, string>>(flags, "headers"),
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxWords: num(flags.max),
    delayMs: num(flags["delay-ms"]),
  });
  out(r);
  return r.hits.length ? 0 : 1;
  } }),
  "nuclei-lite": command({ usage: "nuclei-lite <baseUrl> <outdir>", desc: "template matcher (panels/leaks)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [b, dir] = positional as [string, string, ...string[]];
  
  const { runNucleiLite } = await import("../../domain/nucleiLite.js");
  const r = await runNucleiLite({ baseUrl: b, outputRoot: dir, proxy: await resolveProxy(flags) });
  out(r);
  return r.matched.length ? 0 : 1;
  } }),
  "admin-surface": command({ usage: "admin-surface <baseUrl> <outdir>", desc: "admin/panel surface map", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [baseUrl, dir] = positional as [string, string, ...string[]];
  
  const { probeAdminSurface } = await import("../../domain/adminSurface.js");
  const r = await probeAdminSurface({
    baseUrl, outputRoot: dir,
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    headers: await jobj<Record<string, string>>(flags, "headers"),
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
  });
  out(r);
  // found[] = verified product content; candidates[] are unverified (login wall etc.) and not a hit.
  return r.found.length ? 0 : 1;
  } }),
  "info-leak": command({ usage: "info-leak <baseUrl> <outdir>", desc: "information disclosure (paths/stack/banners/secrets)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeInfoLeak } = await import("../../domain/infoLeak.js");
  const r = await probeInfoLeak({ baseUrl: url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ probed: r.probed, findings: r.findings.length, bySeverity: { high: r.findings.filter(f => f.severity === "high").length, medium: r.findings.filter(f => f.severity === "medium").length, low: r.findings.filter(f => f.severity === "low").length }, detail: r.findings.slice(0, 15), artifacts: r.artifacts });
  return r.findings.length ? 0 : 1;
  } }),
  "coverage": command({ usage: "coverage <baseUrl> <outdir>", desc: "interactive coverage enumeration", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [b, dir] = positional as [string, string, ...string[]];
  
  const { runCoverage } = await import("../../domain/coverage.js");
  out(await runCoverage({ baseUrl: b, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, chromiumPath: typeof flags.chromium === "string" ? flags.chromium : undefined, maxClicksPerCategory: num(flags.max), proxy: await resolveProxy(flags) }));
  return 0;
  } }),
  "site-map": command({ usage: "site-map <baseUrl> <outdir>", desc: "structured site map", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [b, dir] = positional as [string, string, ...string[]];
  
  const { buildSiteMap } = await import("../../domain/siteMap.js");
  out(await buildSiteMap({ baseUrl: b, outputRoot: dir, runtimeMode: (flags.mode === "depth" || flags.mode === "coverage" || flags.mode === "both" ? flags.mode : "static-only"), appType: typeof flags.app === "string" ? flags.app : undefined }));
  return 0;
  } }),
  "asset-graph": command({ usage: "asset-graph <dir> <action>", desc: "asset graph store", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [dir, action] = positional as [string, string, ...string[]];
  
  const { AssetStore } = await import("../../domain/graphs.js");
  const st = new AssetStore(dir);
  await st.load();
  if (action === "counts") { out(st.countsByType()); return 0; }
  if (action === "query") { out(st.queryByType((positional[2] ?? "subdomain") as never).slice(0, 300)); return 0; }
  if (action === "upsert") { st.upsert({ type: positional[2] as never, value: positional[3] ?? "" }); await st.save(); out({ ok: true }); return 0; }
  if (action === "upsert_url") { st.upsertUrl(positional[2] ?? ""); await st.save(); out({ ok: true }); return 0; }
  console.error("unknown action"); return 2;
  } }),

  "cloud-storage": command({ usage: "cloud-storage <buckets> <outdir> [--provider p] [--write]", desc: "anonymous S3/GCS/Azure bucket list/read/write", run: async (ctx) => {    const { positional, flags, out, num, jarr, resolveProxy } = ctx;
  const [buckets, dir] = positional as [string, string, ...string[]];
  
  const { probeCloudStorage } = await import("../../domain/cloudStorage.js");
  const r = await probeCloudStorage({ buckets: jarr(flags, "buckets") ?? buckets.split(","), outputRoot: dir, provider: typeof flags.provider === "string" ? flags.provider as "aws" | "gcs" | "azure" : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), write: flags.write === true, endpoint: typeof flags.endpoint === "string" ? flags.endpoint : undefined });
  out({ findings: r.findings, artifacts: r.artifacts });
  return r.findings.some((f) => f.state === "public-list" || f.state === "write-enabled") ? 0 : 1;
  } }),
  "runtime-config-leak": command({ usage: "runtime-config-leak <baseUrl> <outdir>", desc: "SPA runtime config leakage (config.js/.env, 20 paths, secret classes)", run: async (ctx) => {    const { positional, flags, out, num, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeConfigLeak } = await import("../../domain/configLeak.js");
  const r = await probeConfigLeak({ baseUrl: url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ files: r.files.filter((f) => f.looksLikeConfig), secrets: r.secrets, artifacts: r.artifacts });
  return r.secrets.length ? 0 : 1;
  } }),
};
