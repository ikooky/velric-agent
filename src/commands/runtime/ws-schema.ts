import { command } from "../../cli/shared.js";

export default command({ usage: "ws-schema <runtime_api.json> <outdir>", desc: "WS message field schemas", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [runtimeFile, dir] = positional as [string, string, ...string[]];

const { extractWsSchema } = await import("../../domain/wsSchema.js");
out(await extractWsSchema({ runtimeFile, outputRoot: dir }));
return 0;
} });
