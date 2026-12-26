import { command } from "../../cli/shared.js";

export default command({ usage: "asar-unpack <app.asar> <outdir> [--list-only]", desc: "Electron asar extract + license-check localization", run: async (ctx) => {    const { positional, flags, out, num } = ctx;
const [file, dir] = positional as [string, string, ...string[]];

const { unpackAsar } = await import("../../domain/asarUnpack.js");
const r = await unpackAsar({ asarPath: file, outputRoot: dir, listOnly: flags["list-only"] === true, maxFileBytes: num(flags["max-file"]), maxTotalBytes: num(flags["max-total"]) });
out({ asar: r.asar, bytes: r.bytes, entryCount: r.entryCount, extracted: r.extracted, skipped: r.skipped, package: r.package, obfuscation: r.obfuscation, findings: r.findings, extractedRoot: r.extractedRoot, artifacts: r.artifacts });
return r.findings.length ? 0 : 1;
} });
