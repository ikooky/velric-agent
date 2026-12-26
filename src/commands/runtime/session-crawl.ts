import { command } from "../../cli/shared.js";

export default command({ usage: "session-crawl <baseUrl> <loginUrl> <user> <pass> <outdir>", desc: "authenticated crawl w/ relogin", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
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
} });
