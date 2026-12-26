import { command } from "../../cli/shared.js";

export default command({ usage: "graphql-authz <endpoint> <schemaFile> <outdir>", desc: "GraphQL per-field authz differential", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [endpoint, schemaFile, dir] = positional as [string, string, string, ...string[]];

const { probeGraphqlAuthz } = await import("../../domain/graphqlAuthz.js");
const r = await probeGraphqlAuthz({
  endpoint, schemaFile, outputRoot: dir,
  token: typeof flags.token === "string" ? flags.token : undefined,
  headers: await jobj<Record<string, string>>(flags, "headers"),
  proxy: await resolveProxy(flags),
  timeoutMs: num(flags.timeout),
  maxFields: num(flags["max-fields"]),
});
out(r);
// hit = an anonymous field returned data (unauthed[] is exactly the dataLeak rows) or a low-priv token did.
return r.unauthed.length || r.lowPriv.some((l) => l.dataLeak) ? 0 : 1;
} });
