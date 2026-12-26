import { command } from "../../cli/shared.js";

export default command({ usage: "billing-tamper <checkoutUrl> <outdir> --body-template T --amount N [--order-url U/{ID}]", desc: "price/currency/qty/coupon tampering with order read-back", run: async (ctx) => {    const { positional, flags, out, num, jobj, resolveProxy } = ctx;
const [url, dir] = positional as [string, string, ...string[]];
const amount = num(flags.amount);
if (amount === undefined) { console.error("usage: velric-agent billing-tamper <checkoutUrl> <outdir> --body-template T --amount N [--order-url U/{ID}]"); return 2; }
const { probeBillingTamper } = await import("../../domain/billingTamper.js");
const r = await probeBillingTamper({ url, bodyTemplate: String(flags["body-template"] ?? "{}"), outputRoot: dir, amount, currency: String(flags.currency ?? "USD"), plan: typeof flags.plan === "string" ? flags.plan : undefined, planCheap: typeof flags["plan-cheap"] === "string" ? flags["plan-cheap"] : undefined, coupon: typeof flags.coupon === "string" ? flags.coupon : undefined, orderUrl: typeof flags["order-url"] === "string" ? flags["order-url"] : undefined, cookie: typeof flags.cookie === "string" ? flags.cookie : undefined, bearer: typeof flags.bearer === "string" ? flags.bearer : undefined, headers: await jobj<Record<string, string>>(flags, "headers"), proxy: await resolveProxy(flags), timeoutMs: num(flags.timeout), contentType: typeof flags["content-type"] === "string" ? flags["content-type"] : undefined });
out({ accepted: r.accepted, cases: r.cases, artifacts: r.artifacts });
return r.accepted.length ? 0 : 1;
} });
