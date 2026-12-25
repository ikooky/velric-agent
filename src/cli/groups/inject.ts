import { command, type Ctx } from "../shared.js";

/** 注入 — 语法与参数 */
export const InjectHandlers: Record<string, (ctx: Ctx) => Promise<number>> = {
  "sqli-probe": command({ usage: "sqli-probe <url> <outdir> --param q", desc: "SQL injection differential (error/boolean/time blind/auth-bypass)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeSqli } = await import("../../domain/sqliProbe.js");
  const r = await probeSqli({ url, param: String(flags.param ?? "q"), in: typeof flags.in === "string" ? (flags.in === "body" ? "body" : "query") : "query", bodyTemplate: typeof flags["body-template"] === "string" ? flags["body-template"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), authBypass: flags["auth-bypass"] === true });
  out({ probed: r.probed, confirmed: r.confirmed.length, leads: r.leads.length, detail: [...r.confirmed, ...r.leads].slice(0, 10), artifacts: r.artifacts });
  return r.confirmed.length ? 0 : 1;
  } }),
  "nosqli-probe": command({ usage: "nosqli-probe <url> <outdir> --param id", desc: "NoSQL operator injection ($ne/$gt/$regex/$where, type juggling)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeNosqli } = await import("../../domain/nosqliProbe.js");
  const r = await probeNosqli({ url, param: String(flags.param ?? "id"), in: typeof flags.in === "string" ? (flags.in === "body" ? "body" : "query") : "query", method: typeof flags.method === "string" ? flags.method : undefined, bodyTemplate: typeof flags["body-template"] === "string" ? flags["body-template"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ probed: r.probed, confirmed: r.confirmed.length, leads: r.leads.length, detail: [...r.confirmed, ...r.leads].slice(0, 10), artifacts: r.artifacts });
  return r.confirmed.length ? 0 : 1;
  } }),
  "ldap-probe": command({ usage: "ldap-probe <url> <outdir> --param uid", desc: "LDAP injection (wildcard/filter-widening/boolean-OR, row divergence)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeLdap } = await import("../../domain/ldapProbe.js");
  const r = await probeLdap({ url, param: String(flags.param ?? "uid"), in: typeof flags.in === "string" ? (flags.in === "body" ? "body" : "query") : "query", method: typeof flags.method === "string" ? flags.method : undefined, bodyTemplate: typeof flags["body-template"] === "string" ? flags["body-template"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ probed: r.probed, confirmed: r.confirmed.length, leads: r.leads.length, detail: [...r.confirmed, ...r.leads].slice(0, 10), artifacts: r.artifacts });
  return r.confirmed.length ? 0 : 1;
  } }),
  "ssti-probe": command({ usage: "ssti-probe <url> <outdir> --param q", desc: "SSTI canary arithmetic (11 engine grammars, 49-reflection verdict)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeSsti } = await import("../../domain/sstiProbe.js");
  const r = await probeSsti({ url, param: String(flags.param ?? "q"), in: typeof flags.in === "string" ? (flags.in === "body" ? "body" : "query") : "query", method: typeof flags.method === "string" ? flags.method : undefined, bodyTemplate: typeof flags["body-template"] === "string" ? flags["body-template"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ probed: r.probed, confirmed: r.confirmed.length, detail: r.confirmed, artifacts: r.artifacts });
  return r.confirmed.length ? 0 : 1;
  } }),
  "proto-pollute": command({ usage: "proto-pollute <url> <outdir>", desc: "prototype pollution vectors (__proto__/constructor, JSON body)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probePrototype } = await import("../../domain/protoPollute.js");
  const r = await probePrototype({ url, method: typeof flags.method === "string" ? flags.method : undefined, bodyTemplate: typeof flags["body-template"] === "string" ? flags["body-template"] : undefined, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ probed: r.probed, findings: r.findings.length, detail: r.findings, artifacts: r.artifacts });
  return r.findings.length ? 0 : 1;
  } }),
  "hpp-probe": command({ usage: "hpp-probe <url> <outdir> --params a,b", desc: "HTTP parameter pollution (duplicate/array/comma strategies)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeHpp } = await import("../../domain/hppProbe.js");
  const strList = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
  const r = await probeHpp({ baseUrl: url, outputRoot: dir, params: strList(flags.params) ?? ["id", "q", "page", "redirect", "url"], expectedValue: typeof flags.expected === "string" ? flags.expected : undefined, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ probed: r.probed, findings: r.findings.length, detail: r.findings.slice(0, 10), artifacts: r.artifacts });
  return r.findings.length ? 0 : 1;
  } }),
  "redirect-traverse": command({ usage: "redirect-traverse <url> <outdir> --params a,b", desc: "open redirect + path traversal encodings (Location analysis, passwd oracle)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeRedirectTraversal } = await import("../../domain/redirectTraverse.js");
  const strList2 = (v: string | boolean | undefined): string[] | undefined => typeof v === "string" && v.length > 0 ? v.split(",").map(x => x.trim()).filter(Boolean) : undefined;
  const r = await probeRedirectTraversal({ baseUrl: url, params: strList2(flags.params), pathTraversal: flags["trav-path"] === true, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ redirectProbed: r.redirectProbed, externalRedirects: r.redirectFindings.length, traversalProbed: r.traversalProbed, traversalHits: r.traversalFindings.length, redirectFindings: r.redirectFindings.slice(0, 10), artifacts: r.artifacts });
  return r.redirectFindings.length || r.traversalFindings.length ? 0 : 1;
  } }),

  "deser-surface": command({ usage: "deser-surface <url> <outdir> [--params a,b] [--cookie-name C]", desc: "deserialization surface (Java/PHP/pickle/YAML, ViewState MAC)", run: async (ctx) => {    const { positional, flags, out, num, jarr, resolveProxy } = ctx;
  const [url, dir] = positional as [string, string, ...string[]];
  
  const { probeDeser } = await import("../../domain/deserSurface.js");
  const r = await probeDeser({ url, outputRoot: dir, params: jarr(flags, "params"), cookieName: typeof flags["cookie-name"] === "string" ? flags["cookie-name"] : undefined, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
  out({ passive: r.passive, viewState: r.viewState, exploitable: r.exploitable, probes: r.probes, artifacts: r.artifacts });
  return r.exploitable.length ? 0 : 1;
  } }),
};
