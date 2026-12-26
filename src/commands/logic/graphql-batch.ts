import { command } from "../../cli/shared.js";

export default command({ usage: "graphql-batch <endpoint> <outdir>", desc: "GraphQL depth/alias-bombing limit measurement", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];

const { probeGraphqlBatch } = await import("../../domain/graphqlBatch.js");
const r = await probeGraphqlBatch({ url, queryTemplate: typeof flags["query-template"] === "string" ? flags["query-template"] : undefined, maxDepth: num(flags["max-depth"]), outputRoot: dir, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout) });
out({ probed: r.probed, deepestDepth: Math.max(...r.depthLadder.filter(d => !d.rejected).map(d => d.depth), 0), maxAlias: Math.max(...r.aliasLadder.filter(a => !a.rejected).map(a => a.aliases), 0), unboundedDepth: r.unboundedDepth, unboundedAliases: r.unboundedAliases, depthLadder: r.depthLadder, artifacts: r.artifacts });
return r.unboundedDepth || r.unboundedAliases ? 0 : 1; // hit = the ladder reached its ceiling
} });
