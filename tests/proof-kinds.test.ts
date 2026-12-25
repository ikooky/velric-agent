import { describe, it, expect } from "vitest";
import { coerceProofKind, proofWording, type ProofKind } from "../src/domain/proofKinds.js";

// proofKinds.ts: the fixed proof-kind taxonomy and its verdict→prose table. Pure, no HTTP, no judge.

const KINDS: ProofKind[] = ["unproven", "static_analysis", "reflection_observed", "differential", "content_hash_migration", "identity_marker", "server_state", "oob_callback"];

describe("proofKinds.coerceProofKind", () => {
  it("passes every declared kind through unchanged", () => {
    for (const k of KINDS) expect(coerceProofKind(k)).toBe(k);
  });
  it("fails closed to 'unproven' for anything else (unknown strings, wrong case, non-strings)", () => {
    for (const v of ["Differential", "diff", "reflection", "", "proof", "oob", null, undefined, 0, 1, true, {}, []]) expect(coerceProofKind(v)).toBe("unproven");
  });
});

describe("proofKinds.proofWording", () => {
  it("every PROVING kind has non-empty proved AND unproved wording (nothing improvises prose at report time)", () => {
    for (const k of KINDS.filter((x) => x !== "unproven")) {
      const proved = proofWording(k, true); const unproved = proofWording(k, false);
      expect(proved.length).toBeGreaterThan(0);
      expect(unproved.length).toBeGreaterThan(0);
      expect(proved).not.toBe(unproved);
    }
  });
  it("'unproven' has NO proved wording — a finding with no proof mechanism can never be rendered as proved", () => {
    expect(proofWording("unproven", true)).toBe("");
    expect(proofWording("unproven", false)).toMatch(/lead, not a verdict/);
  });
  it("each kind's proved wording names its deterministic mechanism", () => {
    expect(proofWording("static_analysis", true)).toMatch(/static analysis/);
    expect(proofWording("reflection_observed", true)).toMatch(/reflected/);
    expect(proofWording("differential", true)).toMatch(/response differential/);
    expect(proofWording("content_hash_migration", true)).toMatch(/content-hash migration/);
    expect(proofWording("identity_marker", true)).toMatch(/another principal's exclusive canary/);
    expect(proofWording("server_state", true)).toMatch(/re-read/);
    expect(proofWording("oob_callback", true)).toMatch(/out-of-band callback/);
  });
  it("unproved wording says WHY the mechanism did not hold (the specific failure mode per kind)", () => {
    expect(proofWording("reflection_observed", false)).toMatch(/could not be reproduced/);
    expect(proofWording("differential", false)).toMatch(/did not reproduce/);
    expect(proofWording("content_hash_migration", false)).toMatch(/did not repeat/);
    expect(proofWording("identity_marker", false)).toMatch(/anonymous baselines too/);
    expect(proofWording("server_state", false)).toMatch(/no persistence/);
    expect(proofWording("oob_callback", false)).toMatch(/No OOB interaction/);
  });
  it("wording is deterministic: the same verdict renders the same sentence every time", () => {
    for (const k of KINDS) for (const p of [true, false]) expect(proofWording(k, p)).toBe(proofWording(k, p));
  });
  it("coerced unknown kinds render as unproven, never throw", () => {
    const k = coerceProofKind("nonsense");
    expect(proofWording(k, true)).toBe("");
    expect(proofWording(k, false)).toMatch(/lead, not a verdict/);
  });
});
