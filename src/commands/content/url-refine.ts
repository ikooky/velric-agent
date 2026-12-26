import { command } from "../../cli/shared.js";

export default command({ usage: "url-refine <outdir> --urls a,b", desc: "URL dedupe/classify (--action classify, --fuzzy)", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const dir = positional[0];
const urls = jarr(flags, "urls") ?? (typeof flags["urls-file"] === "string" ? (await (await import("node:fs/promises")).readFile(flags["urls-file"], "utf8")).split("\n").map((l) => l.trim()).filter(Boolean) : undefined);
if (!dir || !urls || urls.length === 0) { console.error("usage: velric-agent url-refine <outdir> --urls a,b"); return 2; }
const { dedupeUrls, classifyUrls } = await import("../../domain/urlRefine.js");
const { writeFile: wf, mkdir: mk } = await import("node:fs/promises");
await mk(dir, { recursive: true });
const { join } = await import("node:path");
if (flags.action === "classify") {
  const r = classifyUrls(urls);
  const bodyStr = JSON.stringify(r, null, 2);
  const path = join(dir, "classified_urls.json");
  await wf(path, bodyStr, "utf8");
  out({ ...r, artifacts: [{ path, bytes: Buffer.byteLength(bodyStr) }] });
} else {
  const r = dedupeUrls({ urls, keepStatic: flags["keep-static"] === true, keepContent: flags["keep-content"] === true, fuzzy: flags.fuzzy === true, whitelist: jarr(flags, "whitelist"), params: flags.params === "has" || flags.params === "none" ? flags.params : undefined });
  const bodyStr = JSON.stringify(r, null, 2);
  const path = join(dir, "deduped_urls.json");
  await wf(path, bodyStr, "utf8");
  out({ ...r, artifacts: [{ path, bytes: Buffer.byteLength(bodyStr) }] });
}
return 0;
} });
