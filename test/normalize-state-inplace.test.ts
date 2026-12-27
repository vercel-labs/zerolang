import assert from "node:assert/strict";
import { test } from "node:test";

import { X86_64_ARCH } from "../src/arch/descriptor.ts";
import { buildCfg } from "../src/verify/cfg.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import {
  copyState,
  emptyFrame,
  equalState,
  intVal,
  normalizeState,
  normalizeStateInPlace,
  noWritten,
  topVal,
  type FlowState,
  type RegVal,
} from "../src/verify/domain.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { applyInsn, solveFlow } from "../src/verify/transfer.ts";

function makeBaseState(lenLo: number, lenHi: number): FlowState {
  const count = X86_64_ARCH.gpr64.length;
  const regs: RegVal[] = [];
  for (let i = 0; i < count; i++) {
    regs.push(topVal());
  }
  return {
    regs,
    lenLo,
    lenHi,
    lengthRegion: "in",
    regions: [],
    frame: emptyFrame(),
    flags: null,
    written: noWritten(count),
  };
}

test("normalizeState is non-idempotent: pass 2 tightens alignment and maxMinusLen (deliver()'s second normalize must stay)", () => {
  // Case A: pass 1 clamps [0, 100] to [8, 8] via minMinusLen=0, maxMinusLen=0 with lenLo=lenHi=8,
  // leaving align=1 because lo !== hi before clamping; pass 2 upgrades align to pow2AlignOfConst(8) = 8.
  const sA = makeBaseState(8, 8);
  sA.regs[0] = intVal(0, 100, 0, 0, 1);

  const pass1A = normalizeState(sA);
  const pass2A = normalizeState(pass1A);
  const r1A = pass1A.regs[0] as RegVal;
  const r2A = pass2A.regs[0] as RegVal;
  assert.equal(r1A.tag, "int");
  assert.equal(r2A.tag, "int");
  if (r1A.tag === "int" && r2A.tag === "int") {
    assert.equal(r1A.lo, 8);
    assert.equal(r1A.hi, 8);
    assert.equal(r1A.align, 1, "pass 1 sees lo!==hi before clamp, so align stays 1");
    assert.equal(r2A.align, 8, "pass 2 sees lo===hi===8 and upgrades align to 8");
  }
  assert.equal(equalState(pass1A, pass2A), false, "normalizeState(pass1) differs from pass1");

  // Case B: pass 1 records maxMinusLen=0 from hi=10 <= lenLo=10, then align=8 rounds [5, 10] to [8, 8];
  // pass 2 observes hi=8 <= lenLo=10 and tightens maxMinusLen from 0 to -2.
  const sB = makeBaseState(10, 10);
  sB.regs[0] = intVal(5, 10, null, null, 8);

  const pass1B = normalizeState(sB);
  const pass2B = normalizeState(pass1B);
  const r1B = pass1B.regs[0] as RegVal;
  const r2B = pass2B.regs[0] as RegVal;
  assert.equal(r1B.tag, "int");
  assert.equal(r2B.tag, "int");
  if (r1B.tag === "int" && r2B.tag === "int") {
    assert.equal(r1B.lo, 8);
    assert.equal(r1B.hi, 8);
    assert.equal(r1B.maxMinusLen, 0);
    assert.equal(r2B.maxMinusLen, -2, "pass 2 tightens maxMinusLen from 0 to -2");
  }
  assert.equal(equalState(pass1B, pass2B), false, "normalizeState(pass1) differs from pass1");
});

test("solveFlow delivers pass-2 normalized state through deliver() while applyInsn normalizes its private copy in place", () => {
  // 2-instruction leaf: `nop; ret` (90 c3)
  const decoded = decodeLeaf([0x90, 0xc3]);
  assert.equal(decoded.ok, true);
  if (!decoded.ok) return;
  const indexOf = new Map<number, number>();
  for (let i = 0; i < decoded.insns.length; i++) {
    indexOf.set(decoded.insns[i]!.offset, i);
  }
  const cfgRes = buildCfg(decoded.insns, indexOf, 2);
  assert.equal(cfgRes.ok, true);
  if (!cfgRes.ok) return;

  // Seed a state where pass 1 (in applyInsn) produces align=1 and pass 2 (in deliver) upgrades align to 8.
  const seed = makeBaseState(8, 8);
  seed.regs[0] = intVal(0, 100, 0, 0, 1);

  // Confirm applyInsn does not mutate caller's input state even though it uses normalizeStateInPlace internally.
  const beforeSnap = copyState(seed);
  const stepped = applyInsn(seed, decoded.insns[0]!, LEAF_PROFILE);
  assert.equal(stepped.ok, true);
  assert.equal(equalState(seed, beforeSnap), true, "applyInsn must not mutate caller state");
  if (stepped.ok) {
    const outReg = stepped.state.regs[0] as RegVal;
    assert.equal(outReg.tag, "int");
    if (outReg.tag === "int") {
      assert.equal(outReg.lo, 8);
      assert.equal(outReg.hi, 8);
      assert.equal(outReg.align, 1, "single pass in applyInsn yields align=1");
    }
  }

  // Run solveFlow with a stepInsn returning the single-pass normalized state:
  // deliver() MUST run the second normalizeState so instruction 1 (`ret`) receives align=8.
  const solved = solveFlow(
    decoded.insns,
    cfgRes.cfg,
    LEAF_PROFILE,
    null,
    seed,
    null,
    null,
    null,
    () => {
      const raw = makeBaseState(8, 8);
      raw.regs[0] = intVal(0, 100, 0, 0, 1);
      return { ok: true, state: normalizeStateInPlace(raw) };
    },
  );
  assert.equal(solved.ok, true);
  if (solved.ok) {
    const retStateReg = solved.states[1]!.regs[0] as RegVal;
    assert.equal(retStateReg.tag, "int");
    if (retStateReg.tag === "int") {
      assert.equal(retStateReg.align, 8, "deliver()'s second normalizeState must upgrade align to 8");
    }
  }
});

test("normalizeStateInPlace matches normalizeState exactly across edge cases", () => {
  const states: FlowState[] = [];

  const s1 = makeBaseState(16, 64);
  s1.regs[0] = intVal(0, 15, null, null, 1);
  states.push(s1);

  const s2 = makeBaseState(10, 5); // inverted lenLo > lenHi early return
  s2.regs[0] = intVal(0, 10, null, null, 1);
  states.push(s2);

  const s3 = makeBaseState(16, 16);
  s3.regs[0] = intVal(1, 3, null, null, 8); // alignment rounding forces lo > hi -> topVal()
  states.push(s3);

  for (const s of states) {
    const expected = normalizeState(s);
    const inPlace = normalizeStateInPlace(copyState(s));
    assert.equal(equalState(inPlace, expected), true);
  }
});
