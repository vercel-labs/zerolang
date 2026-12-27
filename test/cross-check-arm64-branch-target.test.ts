import assert from "node:assert/strict";
import { test } from "node:test";
import { compareWithArm64Oracle, crossCheckArm64 } from "../src/verify/cross-check-arm64.ts";
import { decodeArm64Leaf } from "../src/verify/decode-arm64.ts";
import { decodeArm64WithOracle } from "../src/verify/oracle-arm64.ts";

function u32le(...words: number[]): number[] {
  const out: number[] = [];
  for (const w of words) {
    out.push(w & 0xff, (w >>> 8) & 0xff, (w >>> 16) & 0xff, (w >>> 24) & 0xff);
  }
  return out;
}

test("AArch64 cross-check catches mutated direct branchTarget on b, bl, b.eq, cbz, and tbz", () => {
  const RET = 0xd65f03c0;
  const NOP = 0xd503201f;
  const cases: { name: string; bytes: number[] }[] = [
    { name: "b +4", bytes: u32le(0x14000001, RET) },
    { name: "b -4", bytes: u32le(NOP, 0x17ffffff, RET) },
    { name: "bl +4", bytes: u32le(0x94000001, RET) },
    { name: "b.eq +4", bytes: u32le(0x54000020, RET) },
    { name: "cbz x0, +4", bytes: u32le(0xb4000020, RET) },
    { name: "tbz x0, #3, +4", bytes: u32le(0x36180020, RET) },
  ];

  for (const tc of cases) {
    const dec = decodeArm64Leaf(tc.bytes);
    assert.equal(dec.ok, true, `${tc.name} decodeArm64 failed`);
    if (!dec.ok) continue;
    const oracle = decodeArm64WithOracle(tc.bytes);
    assert.equal(oracle.ok, true, `${tc.name} oracle failed`);
    if (!oracle.ok) continue;

    // Positive: unmutated decoders agree.
    const okRes = crossCheckArm64(tc.bytes, dec.insns);
    assert.equal(okRes.ok, true, `${tc.name} unmutated crossCheckArm64 should pass`);

    const branchIdx = dec.insns.findIndex((ins) => ins.branchTarget !== null);
    assert.ok(branchIdx >= 0, `${tc.name} must contain a direct branch`);

    // Negative 1: mutated numeric branchTarget must be caught.
    const mutated = dec.insns.map((ins, i) =>
      i === branchIdx ? { ...ins, branchTarget: (ins.branchTarget as number) + 4 } : ins,
    );
    const bad = compareWithArm64Oracle(mutated, oracle.insns);
    assert.ok(
      bad.some((d) => d.field === "branchTarget"),
      `${tc.name}: compareWithArm64Oracle must report branchTarget disagreement when primary target is mutated`,
    );

    // Negative 2: dropping branchTarget to null on a direct branch must be caught.
    const nulled = dec.insns.map((ins, i) =>
      i === branchIdx ? { ...ins, branchTarget: null } : ins,
    );
    const badNull = compareWithArm64Oracle(nulled, oracle.insns);
    assert.ok(
      badNull.some((d) => d.field === "branchTarget"),
      `${tc.name}: compareWithArm64Oracle must report branchTarget disagreement when primary target is null`,
    );
  }
});
