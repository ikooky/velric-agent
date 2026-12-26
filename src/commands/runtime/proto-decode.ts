import { command } from "../../cli/shared.js";

export default command({ usage: "proto-decode <hex|base64> <outdir>", desc: "protobuf heuristic decode", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [data, dir] = positional as [string, string, ...string[]];
if ((flags.enc !== undefined && flags.enc !== "hex" && flags.enc !== "base64")) { console.error("usage: velric-agent proto-decode <hex|base64> <outdir>"); return 2; }
const { decodeProtoHeuristic } = await import("../../domain/protoDecode.js");
out(await decodeProtoHeuristic({ data, encoding: (flags.enc === "hex" ? "hex" : "base64") as "hex" | "base64", outputRoot: dir }));
return 0;
} });
