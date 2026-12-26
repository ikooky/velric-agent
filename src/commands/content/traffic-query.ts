import { command } from "../../cli/shared.js";

export default command({ usage: "traffic-query <dir> <action>", desc: "traffic search/get", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [dir, action] = positional as [string, string, ...string[]];

const mod = await import("../../domain/trafficRecorder.js");
if (action === "get") { out(await mod.getTraffic({ outputRoot: dir, id: positional[2] ?? "" })); return 0; }
out(await mod.searchTraffic({ outputRoot: dir, host: typeof flags.host === "string" ? flags.host : undefined, status: num(flags.status), method: typeof flags.method === "string" ? flags.method : undefined, text: typeof flags.text === "string" ? flags.text : undefined, page: num(flags.page), pageSize: num(flags.pageSize) }));
return 0;
} });
