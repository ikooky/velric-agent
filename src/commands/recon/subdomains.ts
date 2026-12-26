import { command } from "../../cli/shared.js";

export default command({ usage: "subdomains <domain> <outdir>", desc: "subdomain enum (crt.sh + CNAME + wordlist)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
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
} });
