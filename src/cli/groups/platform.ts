import { command, type Ctx } from "../shared.js";

/** 平台 — 管道与证据 */
export const PlatformHandlers: Record<string, (ctx: Ctx) => Promise<number>> = {
  "auto": command({ usage: "auto <seed> <outdir>", desc: "deterministic pipeline (checkpoint resume, --fresh)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [seed, dir] = positional as [string, string, ...string[]];
  
  const { runAutoPipeline } = await import("../../application/auto.js");
  out(
    await runAutoPipeline({
      seed,
      outputRoot: dir,
      chromiumPath: typeof flags.chromium === "string" ? flags.chromium : undefined,
      proxy: await resolveProxy(flags),
      cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
      timeoutMs: num(flags.timeout),
      rps: num(flags.rps),
      skipRuntime: flags["skip-runtime"] === true,
      maxPages: num(flags["max-pages"]),
      resume: flags.fresh !== true,
    }),
  );
  return 0;
  } }),
  "auto-batch": command({ usage: "auto-batch <seeds.txt> <outdir>", desc: "batch pipeline + summary (--notify URL)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [seedsFile, dir] = positional as [string, string, ...string[]];
  
  const { runBatch } = await import("../../application/batch.js");
  out(await runBatch({
    seedsFile, outputRoot: dir,
    chromiumPath: typeof flags.chromium === "string" ? flags.chromium : undefined,
    proxy: await resolveProxy(flags),
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    skipRuntime: flags["skip-runtime"] === true,
    notifyWebhook: typeof flags.notify === "string" ? flags.notify : undefined,
  }));
  return 0;
  } }),
  "run-diff": command({ usage: "run-diff <oldDir> <newDir>", desc: "diff two recon runs (attack-surface monitoring)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [oldRoot, newRoot] = positional as [string, string, ...string[]];
  
  const { runDiff } = await import("../../application/runDiff.js");
  out(await runDiff({ oldRoot, newRoot }));
  return 0;
  } }),
  "gen-report": command({ usage: "gen-report <report.json> <outdir>", desc: "findings markdown report", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [reportJson, dir] = positional as [string, string, ...string[]];
  
  const { readFile } = await import("node:fs/promises");
  const { generateReport } = await import("../../application/report.js");
  const content = await readFile(reportJson, "utf8");
  out(await generateReport({ reportJson: content, outputRoot: dir }));
  return 0;
  } }),
  "save-evidence": command({ usage: "save-evidence <items.json> <outdir>", desc: "content-addressed evidence blobs", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [inFile, dir] = positional as [string, string, ...string[]];
  
  const { readFile } = await import("node:fs/promises");
  const { saveEvidence } = await import("../../application/evidence.js");
  const items = JSON.parse(await readFile(inFile, "utf8")) as {
    source: string; label?: string; content: string;
  }[];
  out(await saveEvidence({ outputRoot: dir, items }));
  return 0;
  } }),
  "evidence": command({ usage: "evidence <dir> <action>", desc: "evidence blob store", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [dir, action] = positional as [string, string, ...string[]];
  
  const { EvidenceStore } = await import("../../domain/graphs.js");
  const store = new EvidenceStore(dir);
  await store.load();
  if (action === "put") {
    const { readFile: rf } = await import("node:fs/promises");
    const blob = await store.put(await rf(positional[2] ?? ""), positional[3]);
    await store.save();
    out({ hash: blob.hash, bytes: blob.bytes });
    return 0;
  }
  if (action === "get") { const b = await store.get(positional[2] ?? ""); out({ found: b !== null, bytes: b?.length ?? 0 }); return 0; }
  if (action === "list") { out(store.entries()); return 0; }
  console.error("unknown action"); return 2;
  } }),
  "evidence-bind": command({ usage: "evidence-bind <dir> <action>", desc: "evidence binding lifecycle", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [dir, action] = positional as [string, string, ...string[]];
  
  const mod = await import("../../domain/evidenceBinding.js");
  if (action === "get") { out(await mod.getBindings(dir, positional[2] ?? "")); return 0; }
  if (action === "export") { out(await mod.exportBindings({ root: dir, findingId: positional[2] ?? "", zipPath: positional[3] ?? "evidence.zip" })); return 0; }
  if (action === "bind") {
    const refs = JSON.parse(positional[4] ?? "[]");
    out(await mod.bindEvidence({ root: dir, findingId: positional[2] ?? "", expectedVersion: Number(positional[3] ?? 0), refs }));
    return 0;
  }
  if (action === "reorder") {
    const order = JSON.parse(positional[4] ?? "[]");
    out(await mod.reorderBindings({ root: dir, findingId: positional[2] ?? "", expectedVersion: Number(positional[3] ?? 0), order }));
    return 0;
  }
  if (action === "update" || action === "unbind") {
    const fn = action === "update" ? mod.updateBinding : mod.unbindEvidence;
    out(await fn({ root: dir, findingId: positional[2] ?? "", bindingId: positional[3] ?? "", expectedVersion: Number(positional[4] ?? 0) } as never));
    return 0;
  }
  console.error("unknown action"); return 2;
  } }),
  "exploration-graph": command({ usage: "exploration-graph <dir> <action>", desc: "exploration lineage graph", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [dir, action] = positional as [string, string, ...string[]];
  
  const { ExplorationGraph } = await import("../../domain/graphs.js");
  const g = new ExplorationGraph(dir);
  await g.load();
  if (action === "overview") { out(g.overview()); return 0; }
  if (action === "add_node") { const n = g.addNode(positional[2] as never, positional[3] ?? ""); await g.save(); out({ id: n.id }); return 0; }
  if (action === "add_edge") { g.addEdge(positional[2] ?? "", positional[3] as never, positional[4] ?? ""); await g.save(); out({ ok: true }); return 0; }
  if (action === "anchor") { g.anchor(positional[2] ?? "", positional[3] ?? ""); await g.save(); out({ ok: true }); return 0; }
  if (action === "lineage") { out(g.lineage(positional[2] ?? "")); return 0; }
  if (action === "set_state") { g.setState(positional[2] ?? "", positional[3] as never); await g.save(); out({ ok: true }); return 0; }
  console.error("unknown action"); return 2;
  } }),
  "cold-graph": command({ usage: "cold-graph <dir> <action>", desc: "exploration graph compaction", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [dir, action] = positional as [string, string, ...string[]];
  
  const { ExplorationGraph } = await import("../../domain/graphs.js");
  const cg = await import("../../domain/coldGraph.js");
  const g = new ExplorationGraph(dir);
  await g.load();
  const { stamps, round: prev } = await cg.loadStamps(dir);
  const round = num(flags.round) ?? prev + 1;
  if (action === "compact") {
    cg.touchLive(g, stamps, round - 1);
    const r = cg.compactGraph(g, stamps, round);
    await g.save(); await cg.saveStamps(dir, stamps, round);
    out({ digests: r.digests, folded: r.folded.length, rescued: r.rescued.length });
  } else {
    const r = cg.expandDigest(g, positional[2] ?? "", stamps, round);
    await g.save(); await cg.saveStamps(dir, stamps, round);
    out(r);
  }
  return 0;
  } }),
  "retest": command({ usage: "retest <dir> <action>", desc: "finding retest lifecycle", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [dir, action] = positional as [string, string, ...string[]];
  
  const mod = await import("../../domain/retest.js");
  if (action === "list") { out(await mod.listRetests(dir)); return 0; }
  if (action === "run") {
    out(await mod.runRetest({ root: dir, findingId: positional[2] ?? "", proxy: await resolveProxy(flags) }));
    return 0;
  }
  if (action === "register") {
    const spec = JSON.parse(positional[3] ?? "{}");
    out(await mod.registerFinding({ root: dir, id: positional[2] ?? "", name: spec.name ?? positional[2], severity: spec.severity ?? "medium", poc: spec.poc, predicates: spec.predicates }));
    return 0;
  }
  console.error("unknown action"); return 2;
  } }),
  "export-findings": command({ usage: "export-findings <f> <dir> <fmt>", desc: "findings csv/json/md/sarif export", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [file, dir, fmt] = positional as [string, string, string, ...string[]];
  if (!["csv", "json", "md-all", "sarif"].includes(fmt)) { console.error("usage: velric-agent export-findings <f> <dir> <fmt>"); return 2; }
  const { readFile } = await import("node:fs/promises");
  const { generateReportExports } = await import("../../application/report.js");
  const rep = JSON.parse(await readFile(file, "utf8")) as { findings?: unknown[] };
  const files = await generateReportExports({ outputRoot: dir, format: fmt as "csv" | "json" | "md-all" | "sarif", findings: (rep.findings ?? []) as never[] });
  out({ files });
  return 0;
  } }),
  "scan-platform": command({ usage: "scan-platform <dir> <action>", desc: "native scan platform (projects/tasks/pipeline/assets)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [dir, action] = positional as [string, string, ...string[]];
  
  const mod = await import("../../domain/scanPlatform.js");
  if (action === "create-project") {
    const [name, ...targets] = positional.slice(2);
    if (!name || targets.length === 0) { console.error("usage: scan-platform <dir> create-project <name> <target...>"); return 2; }
    out(await mod.createProject(dir, { name, targets }));
    return 0;
  }
  if (action === "create-task") {
    const [projectId, name, modulesCsv, targetsCsv] = positional.slice(2);
    if (!projectId || !name || !modulesCsv) { console.error("usage: scan-platform <dir> create-task <projectId> <name> <mod1,mod2> [target1,target2 | @sourceTaskId]"); return 2; }
    const modules = modulesCsv.split(",");
    const sourceTask = targetsCsv?.startsWith("@") ? targetsCsv.slice(1) : undefined;
    const targets = sourceTask ? undefined : targetsCsv?.split(",").filter(Boolean);
    out(await mod.createTask(dir, { projectId, name, modules, targets, sourceTask }));
    return 0;
  }
  if (action === "run-task") {
    const [taskId] = positional.slice(2);
    if (!taskId) { console.error("usage: scan-platform <dir> run-task <taskId> [--proxy p] [--cookie c]"); return 2; }
    out(await mod.runTask(dir, { taskId, proxy: typeof flags.proxy === "string" ? flags.proxy : undefined, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined }));
    return 0;
  }
  if (action === "get-task") { out(await mod.getTask(dir, positional[2] ?? "")); return 0; }
  if (action === "list-tasks") { out(await mod.listTasks(dir, positional[2])); return 0; }
  if (action === "list-projects") { out(await mod.listProjects(dir)); return 0; }
  if (action === "list-assets" || action === "count-assets") {
    const query: { type?: string; taskTag?: string; valuePrefix?: string; valueRegex?: string } = {};
    const [type, taskTag, valuePrefix, valueRegex] = positional.slice(2);
    if (type && type !== "-") query.type = type;
    if (taskTag && taskTag !== "-") query.taskTag = taskTag;
    if (valuePrefix && valuePrefix !== "-") query.valuePrefix = valuePrefix;
    if (valueRegex && valueRegex !== "-") query.valueRegex = valueRegex;
    if (action === "list-assets") { out(await mod.listAssets(dir, query, num(flags.page) ?? 1, num(flags.pageSize) ?? 50)); return 0; }
    out(await mod.countAssets(dir, query));
    return 0;
  }
  console.error("unknown action"); return 2;
  } }),
  "hunt-begin": command({ usage: "hunt-begin <goal> <outdir>", desc: "open hunt loop (--max-rounds/--max-cost/--max-duration-min)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [goal, dir] = positional as [string, string, ...string[]];
  
  const { huntBegin } = await import("../../application/huntDriver.js");
  out(await huntBegin({ goal, outputRoot: dir, maxRounds: num(flags["max-rounds"]), maxCost: num(flags["max-cost"]), maxDurationMin: num(flags["max-duration-min"]) }));
  return 0;
  } }),
  "hunt-record": command({ usage: "hunt-record <outdir> --record[-file] F", desc: "write host observations back (goals/facts/findings/assets)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const dir = positional[0];
  const rec = await jobj<Record<string, unknown>>(flags, "record");
  if (!dir || !rec) { console.error("usage: velric-agent hunt-record <outdir> --record[-file] F"); return 2; }
  const { huntRecord } = await import("../../application/huntDriver.js");
  const r = await huntRecord({ outputRoot: dir, ...rec } as never);
  out({ accepted: r.accepted, dropped: r.dropped, dropReasons: r.dropReasons, goalsMet: r.graph.goals.filter((x) => x.met).length, goalsTotal: r.graph.goals.length, facts: r.graph.facts.length, findings: r.graph.findings.length, assets: r.graph.assets.length });
  return 0;
  } }),
  "hunt-overview": command({ usage: "hunt-overview <outdir>", desc: "read hunt state + snapshot ledger evidence", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const dir = positional[0];
  if (!dir) { console.error("usage: velric-agent hunt-overview <outdir>"); return 2; }
  const { huntOverview, exportLedgerEvidence } = await import("../../application/huntDriver.js");
  try { await exportLedgerEvidence(dir); } catch { /* best-effort */ }
  out(await huntOverview(dir));
  return 0;
  } }),
  "waf-adapt": command({ usage: "waf-adapt <url> <payload> <outdir>", desc: "payload transport adaptation vs WAF (--in query|body|header|path)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, payload, dir] = positional as [string, string, string, ...string[]];
  
  const { probeWafAdapt } = await import("../../domain/wafAdapt.js");
  const p = flags.param;
  const inWhere = flags.in;
  const r = await probeWafAdapt({
    url, payload, outputRoot: dir,
    param: typeof p === "string" ? p : undefined,
    in: inWhere === "query" || inWhere === "body" || inWhere === "header" || inWhere === "path" ? inWhere : undefined,
    method: typeof flags.method === "string" ? flags.method : undefined,
    headers: await jobj<Record<string, string>>(flags, "headers"),
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxAttempts: num(flags["max-attempts"]),
  });
  out(r);
  // hit = the payload was delivered past the WAF by some transport (null = every attempt blocked).
  return r.deliveredBy !== null ? 0 : 1;
  } }),
  "oob-confirm": command({ usage: "oob-confirm <url> <outdir> --payloads a,b", desc: "OOB callback confirmation (interactsh)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  const payloads = jarr(flags, "payloads");
  if (!payloads) { console.error("usage: velric-agent oob-confirm <url> <outdir> --payloads a,b"); return 2; }
  const { probeOob } = await import("../../domain/oobConfirm.js");
  const r = await probeOob({
    url, outputRoot: dir, payloads,
    positions: await jarrObj<{ param: string; in: "query" | "body" | "header" | "path" }>(flags, "positions"),
    method: typeof flags.method === "string" ? flags.method : undefined,
    body: typeof flags.body === "string" ? flags.body : undefined,
    rawBody: typeof flags["raw-body"] === "string" ? flags["raw-body"] : undefined,
    headers: await jobj<Record<string, string>>(flags, "headers"),
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    pollMs: num(flags.poll),
  });
  out(r);
  return r.confirmed.length ? 0 : 1;
  } }),
  "smuggle-probe": command({ usage: "smuggle-probe <baseUrl> <outdir>", desc: "request-smuggling differential", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [b, dir] = positional as [string, string, ...string[]];
  
  const { probeSmuggle } = await import("../../domain/smuggle.js");
  const r = await probeSmuggle({ baseUrl: b, outputRoot: dir, proxy: await resolveProxy(flags) });
  out(r);
  return r.differentials.length ? 0 : 1;
  } }),
  "oidc-probe": command({ usage: "oidc-probe <baseUrl> <outdir>", desc: "OAuth/OIDC/SAML config probe", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [b, dir] = positional as [string, string, ...string[]];
  
  const { probeOidc } = await import("../../domain/oidc.js");
  const r = await probeOidc({ baseUrl: b, outputRoot: dir, proxy: await resolveProxy(flags) });
  out(r);
  // hit = a config weakness was found; found[] (an OIDC/OAuth/SAML document exists) is discovery, not a finding.
  return r.findings.length ? 0 : 1;
  } }),
  "cors": command({ usage: "cors <baseUrl> <outdir>", desc: "CORS misconfiguration probe", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [base, dir] = positional as [string, string, ...string[]];
  
  const { probeCors } = await import("../../domain/cors.js");
  const r = await probeCors({ baseUrl: base, outputRoot: dir, proxy: await resolveProxy(flags) });
  out(r);
  return r.misconfigured ? 0 : 1;
  } }),
  "cors-deep": command({ usage: "cors-deep <url> <outdir>", desc: "CORS exploitability matrix (reflection × credentials, preflight)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeCorsDeep } = await import("../../domain/corsDeep.js");
  const strListC = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
  const r = await probeCorsDeep({ url, subdomains: strListC(flags.subdomains), outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ probed: r.probed, exploitable: r.exploitable.length, detail: r.exploitable, preflightMethods: r.preflightMethods, artifacts: r.artifacts });
  return r.exploitable.length ? 0 : 1;
  } }),
  "ws-auth": command({ usage: "ws-auth <wsUrl> <outdir>", desc: "WebSocket auth gap (anonymous upgrade, cross-origin, push; raw RFC6455)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeWsAuth } = await import("../../domain/wsAuth.js");
  const strListW = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
  const r = await probeWsAuth({ url, origins: strListW(flags.origins), outputRoot: dir, headers: await jobj<Record<string, string>>(flags, "headers"), timeoutMs: num(flags.timeout) });
  out({ probed: r.probed, anonymousAccepted: r.anonymousAccepted, crossOriginAccepted: r.crossOriginAccepted, pushWithoutAuth: r.pushWithoutAuth, cases: r.cases, artifacts: r.artifacts });
  return r.anonymousAccepted || r.crossOriginAccepted || r.pushWithoutAuth ? 0 : 1;
  } }),
  "graphql-deep": command({ usage: "graphql-deep <endpoint> <outdir>", desc: "GraphQL introspection + schema", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [ep, dir] = positional as [string, string, ...string[]];
  
  const { probeGraphqlDeep } = await import("../../domain/graphqlDeep.js");
  out(await probeGraphqlDeep({ endpoint: ep, outputRoot: dir, previousSchemaFile: typeof flags.prev === "string" ? flags.prev : undefined, proxy: await resolveProxy(flags) }));
  return 0;
  } }),
  "mine-params": command({ usage: "mine-params <outdir> (--url URL | --remove-diff --merged F --base URL)", desc: "hidden param mining (bucket bisection / remove-diff)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const dir = positional[0];
  const mergedFile = typeof flags.merged === "string" ? flags.merged : undefined;
  const url = typeof flags.url === "string" ? flags.url : undefined;
  if (!dir || (!mergedFile && !url)) { console.error("usage: velric-agent mine-params <outdir> (--url URL | --remove-diff --merged F --base URL)"); return 2; }
  if (flags["remove-diff"] === true) {
    if (!mergedFile) { console.error("--remove-diff requires --merged"); return 2; }
    const { probeParams } = await import("../../application/paramProbe.js");
    out(await probeParams({ mergedFile, outputRoot: dir, baseUrl: typeof flags.base === "string" ? flags.base : undefined, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), maxEndpoints: num(flags["max-endpoints"]) }));
    return 0;
  }
  if (!url) { console.error("--url required for name-guess"); return 2; }
  const { mineHiddenParams } = await import("../../domain/hiddenParams.js");
  const inWhere = flags.in;
  const r = await mineHiddenParams({
    url, outputRoot: dir,
    in: inWhere === "query" || inWhere === "cookie" || inWhere === "header" ? inWhere : undefined,
    words: jarr(flags, "words"),
    learn: flags.learn === true,
    method: typeof flags.method === "string" ? flags.method : undefined,
    body: typeof flags.body === "string" ? flags.body : undefined,
    headers: await jobj<Record<string, string>>(flags, "headers"),
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxWords: num(flags["max-words"]),
    bucketSize: num(flags.bucket),
  });
  out(r);
  return r.found.length ? 0 : 1;
  } }),
  "probe-params": command({ usage: "probe-params <params_merged.json> <outdir>", desc: "per-param differential probe (--max N)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [mergedFile, dir] = positional as [string, string, ...string[]];
  
  const { probeParams } = await import("../../application/paramProbe.js");
  out(
    await probeParams({
      mergedFile,
      outputRoot: dir,
      cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
      proxy: await resolveProxy(flags),
      timeoutMs: num(flags.timeout),
      maxEndpoints: num(flags.max),
    }),
  );
  return 0;
  } }),
  "pii-scan": command({ usage: "pii-scan <recordRoot> <outdir>", desc: "PII/credential exposure scan over recorded traffic", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [recordRoot, dir] = positional as [string, string, ...string[]];
  
  const { scanTrafficPii } = await import("../../domain/piiScan.js");
  const r = await scanTrafficPii({
    recordRoot, outputRoot: dir,
    skipBinary: flags["skip-binary"] === true,
    maxBlobs: num(flags["max-blobs"]),
  });
  out({ blobsScanned: r.blobsScanned, exposures: r.exposures.map((e) => ({ method: e.method, url: e.url, kinds: e.kinds })), credentialPairs: r.credentialPairs.map((c) => ({ name: c.name, url: c.url, method: c.method })), artifacts: r.artifacts });
  return r.exposures.length || r.credentialPairs.length ? 0 : 1;
  } }),
  "replay-tamper": command({ usage: "replay-tamper <recordRoot> <outdir>", desc: "replay recorded exchanges with tamper rules (--rules-file, --apply)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [recordRoot, dir] = positional as [string, string, ...string[]];
  const rules = await jarrObj<{ field: string; in: "body" | "query"; value: string | number | boolean | null; label?: string }>(flags, "rules");
  
  const { replayTamper } = await import("../../domain/replayTamper.js");
  const r = await replayTamper({
    recordRoot, outputRoot: dir,
    exchangeIds: jarr(flags, "ids"),
    rules: (rules ?? []).map((x) => ({ ...x, label: x.label ?? `${x.field}=${String(x.value)}` })),
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    extraHeaders: await jobj<Record<string, string>>(flags, "headers"),
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxExchanges: num(flags.max),
    applyTamper: flags.apply === true,
  });
  out(r);
  return r.accepted.length ? 0 : 1;
  } }),

  "service-unauth": command({ usage: "service-unauth <host> <outdir> [--services ids] [--ports redis=N]", desc: "unauthenticated infra sweep (Redis/Docker/etcd/k8s/ES/prom/Nacos...)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, resolveProxy } = ctx;
  const [host, dir] = positional as [string, string, ...string[]];
  
  const { probeServiceUnauth } = await import("../../domain/serviceUnauth.js");
  const ports = typeof flags.ports === "string"
    ? Object.fromEntries(flags.ports.split(",").map((kv) => { const [k, v] = kv.split("="); return [k ?? "", Number(v)]; }).filter(([k, v]) => k && Number.isFinite(v)))
    : undefined;
  const r = await probeServiceUnauth({ host, outputRoot: dir, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), services: jarr(flags, "services"), ports });
  out({ host: r.host, unauth: r.findings.filter((f) => f.state === "unauth-access"), authRequired: r.findings.filter((f) => f.state === "auth-required"), artifacts: r.artifacts });
  return r.findings.some((f) => f.state === "unauth-access") ? 0 : 1;
  } }),
  "actuator-exploit": command({ usage: "actuator-exploit <baseUrl> <outdir> [--no-rce]", desc: "Spring Actuator: env/heapdump secret mining + gateway SpEL RCE", run: async (ctx) => {    const { positional, flags, out, num, jobj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeActuator } = await import("../../domain/actuatorExploit.js");
  const r = await probeActuator({ baseUrl: url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), rce: flags["no-rce"] === true ? false : true, heapdump: flags["no-heapdump"] === true ? false : true, maxHeapBytes: num(flags["max-heap"]) });
  out({ base: r.base, exposed: r.endpoints.filter((e) => e.status === 200), secrets: r.secrets, routes: r.routes, rce: r.rce, artifacts: r.artifacts });
  return r.endpoints.some((e) => e.status === 200) ? 0 : 1;
  } }),

  "admin-rce": command({ usage: "admin-rce <baseUrl> <panel> <user> <pass> <outdir> [--command id]", desc: "post-login exploit (Tomcat WAR shell/Jenkins console/loot)", run: async (ctx) => {    const { positional, flags, out, num, resolveProxy } = ctx;
  const [url, panel, user, pass, dir] = positional as [string, string, string, string, string, ...string[]];
  
  const { exploitAdmin } = await import("../../domain/adminRce.js");
  const r = await exploitAdmin({ baseUrl: url, panel: panel as never, user, pass, outputRoot: dir, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), command: typeof flags.command === "string" ? flags.command : undefined, keep: flags.keep === true });
  out({ panel: r.panel, authenticated: r.authenticated, actions: r.actions, loot: r.loot, artifacts: r.artifacts });
  return r.authenticated ? 0 : 1;
  } }),
  "actuator-rce": command({ usage: "actuator-rce <baseUrl> <outdir> [--shutdown]", desc: "Jolokia sysprops/env-write/sessions/heap tokens", run: async (ctx) => {    const { positional, flags, out, num, jobj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { exploitActuator } = await import("../../domain/actuatorRce.js");
  const r = await exploitActuator({ baseUrl: url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), maxHeapBytes: num(flags["max-heap"]), shutdown: flags.shutdown === true });
  out({ base: r.base, actions: r.actions, loot: r.loot, artifacts: r.artifacts });
  return r.actions.length ? 0 : 1;
  } }),

  "smuggle-exploit": command({ usage: "smuggle-exploit <httpBaseUrl> <protectedPath> <outdir>", desc: "CL.TE/TE.CL smuggling into an admin bypass + h2c upgrade", run: async (ctx) => {    const { positional, flags, out, num, resolveProxy } = ctx;
  const [base, target, dir] = positional as [string, string, string, ...string[]];
  
  const { probeSmuggleExploit } = await import("../../domain/smuggleExploit.js");
  const r = await probeSmuggleExploit({ baseUrl: base, targetPath: target, outputRoot: dir, timeoutMs: num(flags.timeout), proxy: await resolveProxy(flags) });
  out({ target: r.target, bypass: r.bypass, cases: r.cases, artifacts: r.artifacts });
  return r.bypass ? 0 : 1;
  } }),

  "app-api": command({ usage: "app-api <outdir> --calls-file F", desc: "replay app signed-request protocol (header/query/body placement, hmac/md5/sha, JSON/template material + response envelope decrypt)", run: async (ctx) => {    const { positional, flags, out, jobj, resolveProxy } = ctx;
  const [dir] = positional as [string, ...string[]];
  const calls = await jobj<never[]>(flags, "calls");
  if (!calls) { console.error("usage: velric-agent app-api <outdir> --calls-file F"); return 2; }
  const { callAppApi } = await import("../../domain/appApi.js");
  const r = await callAppApi({ calls, outputRoot: dir, proxy: await resolveProxy(flags), timeoutMs: Number(flags.timeout) || undefined });
  out({ results: r.results.map((x) => ({ name: x.name, status: x.status, ms: x.ms, decrypted: x.decrypted, decryptError: x.decryptError })), artifacts: r.artifacts });
  // 0 = every call answered 2xx; 1 = ran but at least one call failed.
  return r.results.every((x) => x.status >= 200 && x.status < 300) ? 0 : 1;
  } }),
};
