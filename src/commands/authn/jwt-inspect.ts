import { command } from "../../cli/shared.js";

export default command({ usage: "jwt-inspect <outdir>", desc: "JWT decode + weak-secret crack (--wordlist a,b for a custom dictionary)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const dir = positional[0];
if (!dir) { console.error("usage: velric-agent jwt-inspect <outdir>"); return 2; }
const { inspectJwt } = await import("../../domain/jwt.js");
const r = await inspectJwt({
  outputRoot: dir,
  secretsFile: typeof flags.secrets === "string" ? flags.secrets : undefined,
  jsDir: typeof flags.js === "string" ? flags.js : undefined,
  token: typeof flags.token === "string" ? flags.token : undefined,
  wordlist: jarr(flags, "wordlist"),
});
out(r);
// decode alone is not a finding: 0 only when a token carries alg=none or a cracked weak secret.
return r.analyses.some((a) => a.weakSecret !== null || a.algNone) ? 0 : 1;
} });
