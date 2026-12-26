import { command } from "../../cli/shared.js";

export default command({ usage: "hunt-overview <outdir>", desc: "read hunt state + snapshot ledger evidence", run: async (ctx) => {    const { positional, flags, out, num, jarr, jobj, jarrObj, resolveProxy } = ctx;
const dir = positional[0];
if (!dir) { console.error("usage: velric-agent hunt-overview <outdir>"); return 2; }
const { huntOverview, exportLedgerEvidence } = await import("../../application/huntDriver.js");
try { await exportLedgerEvidence(dir); } catch { /* best-effort */ }
out(await huntOverview(dir));
return 0;
} });
