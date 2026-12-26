import { command } from "../../cli/shared.js";

export default command({ usage: "graphql-deep <endpoint> <outdir>", desc: "GraphQL introspection + schema", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [ep, dir] = positional as [string, string, ...string[]];

const { probeGraphqlDeep } = await import("../../domain/graphqlDeep.js");
out(await probeGraphqlDeep({ endpoint: ep, outputRoot: dir, previousSchemaFile: typeof flags.prev === "string" ? flags.prev : undefined, proxy: await resolveProxy(flags) }));
return 0;
} });
