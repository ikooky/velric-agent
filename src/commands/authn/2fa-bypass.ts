import { command } from "../../cli/shared.js";

export default command({ usage: "2fa-bypass <loginUrl> <verifyUrl> <protectedUrl> <outdir> --body-template T --user U --pass P", desc: "2FA step skip / OTP replay", run: async (ctx) => {    const { positional, flags, out, num, jobj, resolveProxy } = ctx;
const [login, verify, protectedUrl, dir] = positional as [string, string, string, string, ...string[]];

const { probeTwoFaBypass } = await import("../../domain/twoFaBypass.js");
const r = await probeTwoFaBypass({ loginUrl: login, verifyUrl: verify, protectedUrl, bodyTemplate: String(flags["body-template"] ?? "{}"), verifyTemplate: typeof flags["verify-template"] === "string" ? flags["verify-template"] : undefined, tokenField: typeof flags["token-field"] === "string" ? flags["token-field"] : undefined, user: String(flags.user ?? ""), pass: String(flags.pass ?? ""), code: typeof flags.code === "string" ? flags.code : undefined, outputRoot: dir, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), headers: await jobj<Record<string, string>>(flags, "headers") });
out({ otpStepDetected: r.otpStepDetected, exploitable: r.exploitable, probes: r.probes, artifacts: r.artifacts });
return r.exploitable ? 0 : 1;
} });
