import { command } from "../../cli/shared.js";

export default command({ usage: "otp-brute <url> <outdir> --body-template T", desc: "OTP/2FA rate-limit & lockout measurement (+2FA secret leak detection)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeOtpBrute } = await import("../../domain/otpBrute.js");
const r = await probeOtpBrute({ url, bodyTemplate: String(flags["body-template"] ?? "{}"), samples: num(flags.samples), outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ secretLeak: r.secretLeak, sent: r.sent, rateLimited: r.rateLimited, lockout: r.lockoutSigns.length, bruteForceable: r.bruteForceable, estimateSeconds: r.estimateSeconds, artifacts: r.artifacts });
// hit = OTP endpoint is brute-forceable OR a 2FA secret leaked in plaintext.
return r.bruteForceable || r.secretLeak.length > 0 ? 0 : 1;
} });
