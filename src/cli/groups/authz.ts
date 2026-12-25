import { command, type Ctx } from "../shared.js";

/** 授权 — 越权与访问控制 */
export const AuthzHandlers: Record<string, (ctx: Ctx) => Promise<number>> = {
  "auth-probe": command({ usage: "auth-probe <api_merged.txt> <outdir>", desc: "anonymous vs auth access mapping", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [endpointsFile, dir] = positional as [string, string, ...string[]];
  
  const { probeAuth } = await import("../../domain/authProbe.js");
  out(await probeAuth({ endpointsFile, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags) }));
  return 0;
  } }),
  "idor-prescreen": command({ usage: "idor-prescreen <params_merged.json> <outdir>", desc: "IDOR candidate prescreen", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [mergedFile, dir] = positional as [string, string, ...string[]];
  
  const { prescreenIdor } = await import("../../domain/authProbe.js");
  const r = await prescreenIdor({ mergedFile, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags) });
  out(r);
  // prescreen hit = a variant returned a different response than the original; same-response / 404-on-variant are misses.
  return r.candidates.some((c) => c.verdict === "different-response") ? 0 : 1;
  } }),
  "idor-deep": command({ usage: "idor-deep <outdir> --endpoints[-file] JSON", desc: "three-reference IDOR oracle probing (--write for write-IDOR)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const dir = positional[0];
  const endpoints = await jarrObj<{ method: string; path: string; fields: { name: string; in: string }[] }>(flags, "endpoints");
  if (!dir || !endpoints) { console.error("usage: velric-agent idor-deep <outdir> --endpoints[-file] JSON"); return 2; }
  const { probeIdorDeep } = await import("../../domain/idorDeep.js");
  const r = await probeIdorDeep({
    endpoints, outputRoot: dir,
    baseUrl: typeof flags.base === "string" ? flags.base : undefined,
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    headers: await jobj<Record<string, string>>(flags, "headers"),
    writeMode: flags["write"] === true,
    writePayload: await jobj<Record<string, unknown>>(flags, "write-payload"),
    writeMethod: typeof flags["write-method"] === "string" ? flags["write-method"] : undefined,
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxTargets: num(flags["max-targets"]),
    objectIds: jarr(flags, "ids"),
  });
  out(r);
  // hit = any candidate judged idor-* (suspect / confirmed / confirmed-identity / confirmed-write).
  return r.candidates.some((c) => c.verdict.startsWith("idor-")) ? 0 : 1;
  } }),
  "authz-replay": command({ usage: "authz-replay <recordRoot> <outdir> --roles[-file] JSON", desc: "authz differential replay (live-baseline verdicts)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [recordRoot, dir] = positional as [string, string, ...string[]];
  const roles = await jobj<Record<string, string>>(flags, "roles");
  if (!roles) { console.error("usage: velric-agent authz-replay <recordRoot> <outdir> --roles[-file] JSON"); return 2; }
  const { replayAuthz } = await import("../../domain/authzReplay.js");
  const r = await replayAuthz({
    recordRoot, outputRoot: dir, roles,
    roleHeaders: await jobj<Record<string, Record<string, string>>>(flags, "role-headers"),
    markers: await jobj<Record<string, string[]>>(flags, "markers"),
    // domain default is anonymous=true; only an explicit --anonymous=false turns it off
    anonymous: typeof flags.anonymous === "boolean" ? flags.anonymous : undefined,
    exchangeIds: jarr(flags, "ids"),
    methods: jarr(flags, "methods"),
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxExchanges: num(flags.max),
    denyFingerprints: jarr(flags, "deny-fingerprints"),
    readOnly: flags["read-only"] === true,
    apply: flags.apply === true,
  });
  out({ replayed: r.replayed, bypassed: r.bypassed.map((c) => ({ url: c.url, role: c.role, note: c.note })), enforced: r.enforced.length, unknown: r.unknown.length, artifacts: r.artifacts });
  // Dry inventory (apply=false) is a listing, not a verdict: exit 0. With replay applied, 0 only when a bypass was proven.
  // 0 only when a replay proved a bypass. Dry inventory (no --apply) is a listing: exit 1.
  return flags.apply === true && r.bypassed.length > 0 ? 0 : 1;
  } }),
  "role-matrix": command({ usage: "role-matrix <reconRoot> <outdir> --roles[-file] JSON [--role-levels[-file] J] [--expectations[-file] J]", desc: "cross-role access matrix (judged by core/verdict; expectation reconciliation)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [reconRoot, dir] = positional as [string, string, ...string[]];
  const roles = await jobj<Record<string, string>>(flags, "roles");
  if (!roles) { console.error("usage: velric-agent role-matrix <reconRoot> <outdir> --roles[-file] JSON [--role-levels[-file] J] [--expectations[-file] J]"); return 2; }
  const { probeRoleMatrix } = await import("../../domain/roleMatrix.js");
  const r = await probeRoleMatrix({
    reconRoot, outputRoot: dir, roles,
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxEndpoints: num(flags["max-endpoints"]),
    roleLevels: await jobj<Record<string, number>>(flags, "role-levels"),
    expectations: await jobj<Record<string, readonly string[]>>(flags, "expectations"),
  });
  out(r);
  // hit = a low-priv role allowed where a credentialed role is denied (escalation) or a declared expectation is violated.
  return r.escalations.length || r.violations.length ? 0 : 1;
  } }),
  "role-escalate": command({ usage: "role-escalate <url> <outdir> --body-template {}", desc: "privilege escalation params (role field injection differential)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeRoleEscalation } = await import("../../domain/roleEscalate.js");
  const strList3 = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
  const r = await probeRoleEscalation({ url, method: typeof flags.method === "string" ? flags.method : undefined, bodyTemplate: typeof flags["body-template"] === "string" ? flags["body-template"] : undefined, fields: strList3(flags.fields), outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), uniquify: flags.uniquify === true });
  out({ probed: r.probed, findings: r.findings.length, detail: r.findings.slice(0, 15), artifacts: r.artifacts });
  return r.findings.length ? 0 : 1;
  } }),
  "mass-assign": command({ usage: "mass-assign <recordRoot> <outdir>", desc: "mass-assignment sink probe (--fields a,b)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [recordRoot, dir] = positional as [string, string, ...string[]];
  
  const { probeMassAssign } = await import("../../domain/massAssign.js");
  const r = await probeMassAssign({
    recordRoot, outputRoot: dir,
    credential: typeof flags.credential === "string" ? flags.credential : undefined,
    exchangeIds: jarr(flags, "ids"),
    fields: jarr(flags, "fields"),
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxExchanges: num(flags.max),
    apply: flags.apply === true,
  });
  out({ probed: r.probed, sinks: r.sinks.map((o) => ({ url: o.url, field: o.field, verdict: o.verdict, note: o.note })), outcomes: r.outcomes, artifacts: r.artifacts });
  return r.sinks.length ? 0 : 1;
  } }),
  "api-version": command({ usage: "api-version <versioned-api-url> <outdir>", desc: "API version authz drift (v0..v4 downgrade leaks)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeApiVersion } = await import("../../domain/apiVersion.js");
  const strListV = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
  const r = await probeApiVersion({ url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), extraPrefixes: strListV(flags.prefixes), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ probed: r.probed, leaks: r.leaks.length, detail: r.leaks.slice(0, 10), artifacts: r.artifacts });
  return r.leaks.length ? 0 : 1;
  } }),
  "header-bypass": command({ usage: "header-bypass <outdir> --urls a,b", desc: "auth-header bypass variants (X-Original-URL etc.)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const dir = positional[0];
  const urls = jarr(flags, "urls");
  if (!dir || !urls) { console.error("usage: velric-agent header-bypass <outdir> --urls a,b"); return 2; }
  const { probeHeaderBypass } = await import("../../domain/headerBypass.js");
  const r = await probeHeaderBypass({
    urls, outputRoot: dir,
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    headers: await jobj<Record<string, string>>(flags, "headers"),
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxUrls: num(flags.max),
  });
  out(r);
  return r.bypasses.length ? 0 : 1;
  } }),
  "verb-matrix": command({ usage: "verb-matrix <outdir> --urls a,b [--allow-destructive]", desc: "HTTP verb override matrix probe (judged by core/verdict; mutating verbs only with --allow-destructive)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const dir = positional[0];
  const urls = jarr(flags, "urls");
  if (!dir || !urls) { console.error("usage: velric-agent verb-matrix <outdir> --urls a,b [--allow-destructive]"); return 2; }
  const { probeVerbMatrix } = await import("../../domain/verbMatrix.js");
  const r = await probeVerbMatrix({
    urls, outputRoot: dir,
    cookie: typeof flags.cookie === "string" ? flags.cookie : undefined,
    headers: await jobj<Record<string, string>>(flags, "headers"),
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxUrls: num(flags.max),
    allowDestructive: flags["allow-destructive"] === true,
  });
  out(r);
  return r.verbGaps.length ? 0 : 1;
  } }),
  "graphql-authz": command({ usage: "graphql-authz <endpoint> <schemaFile> <outdir>", desc: "GraphQL per-field authz differential", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [endpoint, schemaFile, dir] = positional as [string, string, string, ...string[]];
  
  const { probeGraphqlAuthz } = await import("../../domain/graphqlAuthz.js");
  const r = await probeGraphqlAuthz({
    endpoint, schemaFile, outputRoot: dir,
    token: typeof flags.token === "string" ? flags.token : undefined,
    headers: await jobj<Record<string, string>>(flags, "headers"),
    proxy: await resolveProxy(flags),
    timeoutMs: num(flags.timeout),
    maxFields: num(flags["max-fields"]),
  });
  out(r);
  // hit = an anonymous field returned data (unauthed[] is exactly the dataLeak rows) or a low-priv token did.
  return r.unauthed.length || r.lowPriv.some((l) => l.dataLeak) ? 0 : 1;
  } }),

  "path-auth-bypass": command({ usage: "path-auth-bypass <protectedUrl> <outdir>", desc: "path-confusion filter bypass (20 vector matrix, soft-404 calibrated)", run: async (ctx) => {    const { positional, flags, out, num, jobj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probePathBypass } = await import("../../domain/pathAuthBypass.js");
  const r = await probePathBypass({ protectedUrl: url, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ denied: r.denied, bypassed: r.bypassed, variants: r.variants, artifacts: r.artifacts });
  return r.bypassed.length ? 0 : 1;
  } }),

  "signed-url": command({ usage: "signed-url <signedUrl> <outdir>", desc: "signed-URL enforcement (signature/expiry strip, key case, dot-segment)", run: async (ctx) => {    const { positional, flags, out, num, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeSignedUrl } = await import("../../domain/signedUrl.js");
  const r = await probeSignedUrl({ url, outputRoot: dir, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ signed: r.signed, exploitable: r.exploitable, cases: r.cases, artifacts: r.artifacts });
  return r.exploitable ? 0 : 1;
  } }),
};
