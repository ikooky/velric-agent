import { command } from "../../cli/shared.js";

export default command({ usage: "hash-crack <hash[,hash]|file> <outdir> [--wordlist-file F]", desc: "identify + dictionary/rule crack (md5/sha/scrypt/pbkdf2)", run: async (ctx) => {    const { positional, flags, out, num } = ctx;
const [hashesArg, dir] = positional as [string, string, ...string[]];

const { readFile } = await import("node:fs/promises");
const hashes = hashesArg.includes(",") ? hashesArg.split(",").map((h) => h.trim()) : /\.[a-z]+$/i.test(hashesArg) ? (await readFile(hashesArg, "utf8").catch(() => hashesArg)).split(/\r?\n/).map((h) => h.trim()).filter(Boolean) : [hashesArg];
const wordlist = typeof flags["wordlist-file"] === "string" ? (await readFile(flags["wordlist-file"], "utf8")).split(/\r?\n/).map((w) => w.trim()).filter(Boolean) : undefined;
const { crackHashes } = await import("../../domain/hashCrack.js");
const r = await crackHashes({ hashes, outputRoot: dir, wordlist, rules: flags["no-rules"] !== true, maxSeconds: num(flags["max-seconds"]) });
out({ cracked: r.cracked, unsupported: r.unsupported, attempts: r.attempts, elapsedMs: r.elapsedMs, artifacts: r.artifacts });
return r.cracked.length ? 0 : 1;
} });
