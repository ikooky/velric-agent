import { command } from "../../cli/shared.js";

export default command({ usage: "cloud-storage <buckets> <outdir> [--provider p] [--write]", desc: "anonymous S3/GCS/Azure bucket list/read/write", run: async (ctx) => {    const { positional, flags, out, num, jarr, resolveProxy } = ctx;
const [buckets, dir] = positional as [string, string, ...string[]];

const { probeCloudStorage } = await import("../../domain/cloudStorage.js");
const r = await probeCloudStorage({ buckets: jarr(flags, "buckets") ?? buckets.split(","), outputRoot: dir, provider: typeof flags.provider === "string" ? flags.provider as "aws" | "gcs" | "azure" : undefined, proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), write: flags.write === true, endpoint: typeof flags.endpoint === "string" ? flags.endpoint : undefined });
out({ findings: r.findings, artifacts: r.artifacts });
return r.findings.some((f) => f.state === "public-list" || f.state === "write-enabled") ? 0 : 1;
} });
