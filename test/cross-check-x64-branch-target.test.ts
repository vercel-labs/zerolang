import assert from "node:assert/strict";
import { test } from "node:test";
import { compareWithOracle, crossCheck } from "../src/verify/cross-check.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import { decodeWithOracle } from "../src/verify/oracle-x64.ts";

test("x86-64 cross-check catches mutated direct branchTarget on jmp, jcc, and call", () => {
  const cases: { name: string; bytes: number[] }[] = [
    { name: "jmp rel8", bytes: [0xeb, 0x00, 0xc3] },
    { name: "jmp rel32 negative", bytes: [0x90, 0xe9, 0xfa, 0xff, 0xff, 0xff] },
    { name: "jcc rel8", bytes: [0x74, 0x01, 0x90, 0xc3] },
    { name: "call rel32", bytes: [0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3] },
  ];

  for (const tc of cases) {
    const dec = decodeLeaf(tc.bytes);
    assert.equal(dec.ok, true, `${tc.name} decodeX64 failed`);
    if (!dec.ok) continue;
    const oracle = decodeWithOracle(tc.bytes);
    assert.equal(oracle.ok, true, `${tc.name} oracle failed`);
    if (!oracle.ok) continue;

    // Positive: unmutated decoders agree.
    const okRes = crossCheck(tc.bytes, dec.insns);
    assert.equal(okRes.ok, true, `${tc.name} unmutated crossCheck should pass`);

    const branchIdx = dec.insns.findIndex((ins) => ins.branchTarget !== null);
    assert.ok(branchIdx >= 0, `${tc.name} must contain a direct branch`);

    // Negative 1: mutated numeric branchTarget must be caught.
    const mutated = dec.insns.map((ins, i) =>
      i === branchIdx ? { ...ins, branchTarget: (ins.branchTarget as number) + 4 } : ins,
    );
    const bad = compareWithOracle(mutated, oracle.insns);
    assert.ok(
      bad.some((d) => d.field === "branchTarget"),
      `${tc.name}: compareWithOracle must report branchTarget disagreement when primary target is mutated`,
    );

    // Negative 2: dropping branchTarget to null on a direct branch must be caught.
    const nulled = dec.insns.map((ins, i) =>
      i === branchIdx ? { ...ins, branchTarget: null } : ins,
    );
    const badNull = compareWithOracle(nulled, oracle.insns);
    assert.ok(
      badNull.some((d) => d.field === "branchTarget"),
      `${tc.name}: compareWithOracle must report branchTarget disagreement when primary target is null`,
    );
  }
});
