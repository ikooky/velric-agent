import { command } from "../../cli/shared.js";

export default command({ usage: "login-replay <url> <u> <p> <outdir>", desc: "login + cookie export", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [b, user, passArg, dir] = positional as [string, string, string, string, ...string[]];
// --pass-file reads the password from a file (0600) instead of argv,
// where local users can see it in /proc.
let pass = passArg;
if (typeof flags["pass-file"] === "string") {
  const { readFile: rf } = await import("node:fs/promises");
  pass = (await rf(flags["pass-file"], "utf8")).trim();
}
if (!pass) { console.error("usage: velric-agent login-replay <url> <u> <p> <outdir>"); return 2; }
const { replayLogin } = await import("../../domain/loginReplay.js");
out(await replayLogin({ baseUrl: b, username: user, password: pass, outputRoot: dir, chromiumPath: typeof flags.chromium === "string" ? flags.chromium : undefined, proxy: await resolveProxy(flags) }));
return 0;
} });
