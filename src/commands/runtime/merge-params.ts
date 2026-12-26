import { command } from "../../cli/shared.js";
import { mergeParamSamples } from "../../application/paramMerge.js";

export default command({ usage: "merge-params <samples.json> <outdir>", desc: "param matrix merge", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const [samples, dir] = positional as [string, string, ...string[]];

out(await mergeParamSamples({ samplesFile: samples, outputRoot: dir }));
return 0;
} });
