import { command } from "../../cli/shared.js";

export default command({ usage: "oauth-bypass <authzUrl-{REDIRECT}> <legitRedirect> <outdir>", desc: "OAuth redirect_uri matrix + PKCE downgrade (takeover)", run: async (ctx) => {    const { positional, flags, out, num, jobj, resolveProxy } = ctx;
const [authz, redirect, dir] = positional as [string, string, string, ...string[]];

const { probeOAuthBypass } = await import("../../domain/oauthBypass.js");
const r = await probeOAuthBypass({ authzUrl: authz, redirect, outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), pkce: flags.pkce !== false });
out({ honest: r.honest, takeoverRisk: r.takeoverRisk, accepted: r.vectors.filter((v) => v.verdict === "accepted"), aux: r.aux, artifacts: r.artifacts });
return r.takeoverRisk ? 0 : 1;
} });
