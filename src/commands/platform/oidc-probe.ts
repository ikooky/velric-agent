import { command } from "../../cli/shared.js";

export default command({ usage: "oidc-probe <baseUrl> <outdir>", desc: "OAuth/OIDC/SAML config probe", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [b, dir] = positional as [string, string, ...string[]];

const { probeOidc } = await import("../../domain/oidc.js");
const r = await probeOidc({ baseUrl: b, outputRoot: dir, proxy: await resolveProxy(flags) });
out(r);
// hit = a config weakness was found; found[] (an OIDC/OAuth/SAML document exists) is discovery, not a finding.
return r.findings.length ? 0 : 1;
} });
