import { describe, it, expect, beforeEach } from "vitest";
import { runCommand, tmpOut, rmOut } from "./helpers.js";
import { runCli } from "../src/cli/index.js";
import { writeFile } from "node:fs/promises";

// hunt-begin / hunt-record: the observation-ledger host. Locks the three host-visible invariants:
// a record is accepted per field, a malformed record (list field that is not a list) is a usage
// error rather than a crash, and a wrong runId / stale version is refused.
describe("hunt driver", () => {
  let out: string;
  beforeEach(async () => { out = await tmpOut("hunt"); });
  const begin = async (goal = "map the auth surface") => runCommand("hunt-begin", [goal, out]) as Promise<{ code: number; json: { runId: string; version: number; goal: string } }>;

  it("hunt-begin creates the graph and returns the runId", async () => {
    const r = await begin();
    expect(r.code).toBe(0);
    expect(r.json.runId).toMatch(/^[0-9a-f-]{36}$/);
    expect(r.json.version).toBe(1);
    expect(r.json.goal).toBe("map the auth surface");
    rmOut(out);
  });

  it("hunt-record: duplicate goals dedupe; a fact citing no ledger URL is dropped whatever its confidence (anti-hallucination gate)", async () => {
    await begin();
    const recFile = `${out}/rec.json`;
    await writeFile(recFile, JSON.stringify({ goals: [{ summary: "find admin endpoints" }, { summary: "find admin endpoints" }], facts: [
      { summary: "observed claim", evidence: "https://example.test/x returned 200", confidence: "observed" }, // no ledger entry → dropped
      { evidence: "no summary" },                                                                                 // dropped
      { summary: "inferred claim", evidence: "https://example.test/y looks like the admin API", confidence: "inferred" }, // also gated
    ] }));
    const r = await runCommand("hunt-record", [out], { "record-file": recFile }) as { code: number; json: { accepted: number; dropped: number; dropReasons: string[]; goalsTotal: number; facts: number } };
    expect(r.code).toBe(0);
    expect(r.json.goalsTotal).toBe(1);
    expect(r.json.facts).toBe(0);      // no fact cites a URL that is in the ledger
    expect(r.json.accepted).toBe(1);   // the goal only
    expect(r.json.dropped).toBe(3);
    expect(r.json.dropReasons[0]).toMatch(/url not in ledger: https:\/\/example\.test\/x/);
    expect(r.json.dropReasons[1]).toBe("fact missing summary");
    expect(r.json.dropReasons[2]).toMatch(/url not in ledger: https:\/\/example\.test\/y/);
    rmOut(out);
  });

  it("hunt-record with a non-array list field → exit 2, nothing recorded", async () => {
    await begin();
    const recFile = `${out}/bad.json`;
    await writeFile(recFile, JSON.stringify({ goals: "oops" }));
    const r = await runCommand("hunt-record", [out], { "record-file": recFile });
    expect(r.code).toBe(2); // usage error (dispatch does not surface stderr to the harness)
    const again = await runCommand("hunt-record", [out], { record: JSON.stringify({ goals: [{ summary: "later" }] }) }) as { json: { goalsTotal: number } };
    expect(again.json.goalsTotal).toBe(1); // the malformed record left no partial state
    rmOut(out);
  });

  it("hunt-record: a record carrying a foreign runId is refused; a stale expectedVersion is refused (both come from the record, not flags)", async () => {
    const b = await begin();
    // dispatch() lets a domain error propagate; the process boundary (runCli) turns it into exit 1 + a JSON error line.
    const errLines: string[] = []; const origErr = console.error; console.error = (l: string) => { errLines.push(l); };
    const wrongCode = await runCli(["hunt-record", out, "--record", JSON.stringify({ runId: "not-the-run", goals: [{ summary: "x" }] })]);
    console.error = origErr;
    expect(wrongCode).toBe(1);
    expect(JSON.parse(errLines.join("\n")).error.message).toBe("runId mismatch");
    const ok = await runCommand("hunt-record", [out], { record: JSON.stringify({ expectedVersion: b.json.version, goals: [{ summary: "x" }] }) });
    expect(ok.code).toBe(0);
    let staleMsg = "";
    try { await runCommand("hunt-record", [out], { record: JSON.stringify({ expectedVersion: b.json.version, goals: [{ summary: "y" }] }) }); } catch (e) { staleMsg = (e as Error).message; }
    expect(staleMsg).toBe("graph version conflict"); // version moved on after the first record
    rmOut(out);
  });

  it("hunt-record: a stray outputRoot key in the record cannot redirect writes away from <outdir>", async () => {
    await begin();
    const elsewhere = await tmpOut("hunt-elsewhere");
    await writeFile(`${out}/rec.json`, JSON.stringify({ outputRoot: elsewhere, goals: [{ summary: "goes to <outdir>" }] }));
    const r = await runCommand("hunt-record", [out], { "record-file": `${out}/rec.json` }) as { code: number; json: { goalsTotal: number } };
    expect(r.code).toBe(0);
    expect(r.json.goalsTotal).toBe(1);
    expect((await runCommand("hunt-overview", [elsewhere]) as { json: { goalsTotal: number } }).json.goalsTotal).toBe(0); // untouched
    rmOut(elsewhere); rmOut(out);
  });

  it("usage: no goal → exit 2; unknown command path stays exit 2", async () => {
    expect((await runCommand("hunt-begin", [])).code).toBe(2);
    expect((await runCommand("hunt-record", [])).code).toBe(2);
    expect((await runCommand("hunt-record", [out])).code).toBe(2); // no --record
  });
});
