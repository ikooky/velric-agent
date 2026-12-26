import { command } from "../../cli/shared.js";

export default command({ usage: "device-login <loginUrl> <outdir> [--body-template T] [--extra-body[-file] J] [--sign-scheme[-file] J] [--cipher-key K]", desc: "anonymous device-registration login probe (unlimited account minting) — signed logins supported", run: async (ctx) => {    const { positional, flags, out, jobj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeDeviceLogin } = await import("../../domain/deviceLogin.js");
const r = await probeDeviceLogin({
  url, outputRoot: dir,
  bodyTemplate: typeof flags["body-template"] === "string" ? flags["body-template"] : undefined,
  extraBody: await jobj<Record<string, unknown>>(flags, "extra-body"),
  signScheme: await jobj<import("../../core/signing.js").SigningScheme>(flags, "sign-scheme"),
  cipherKey: typeof flags["cipher-key"] === "string" ? flags["cipher-key"] : undefined,
  proxy: await resolveProxy(flags),
});
out({ working: r.working, unlimited: r.unlimited, minted: r.minted, artifacts: r.artifacts });
return r.working.length ? 0 : 1;
} });
