import assert from "node:assert/strict";
import { test } from "node:test";

import { AARCH64_ARCH, DEFAULT_ARCH, archGprIndex } from "../src/arch/descriptor.ts";
import type { DecodedInsn } from "../src/arch/insn.ts";
import { decodeLeaf } from "../src/verify/decode-x64.ts";
import {
  MAX_ALIGN,
  MAX_TRACKED,
  addRegBound,
  emptyFrame,
  equalState,
  intVal,
  isInt,
  isPtr,
  joinState,
  noWritten,
  ptrVal,
  ptrWalking,
  sintVal,
  stateLeq,
  topVal,
  type FlowState,
  type RegVal,
  type RegionState,
} from "../src/verify/domain.ts";
import { verifyLeaf } from "../src/verify/index.ts";
import { LEAF_PROFILE } from "../src/verify/isa-profile.ts";
import { liftAndCheckX64 } from "../src/verify/lift-x64.ts";
import { applyInsn } from "../src/verify/transfer.ts";
import { makeIrStepInsnX64 } from "../src/verify/transfer-ir.ts";
import {
  checkX64StringBoundsFlow,
  checkX64StringSpatialBounds,
  isDirectionFlagResetInsn,
  joinDirectionFlagZero,
  maySetDirectionFlagInsn,
  parseX64StringOp,
  stepDirectionFlagZero,
  type X64StringPtrRegionBound,
} from "../src/verify/x64-string-bounds.ts";

function decodeOneX64(bytes: readonly number[]): DecodedInsn {
  const res = decodeLeaf(bytes);
  assert.equal(res.ok, true, `expected decode ok for ${bytes.map((b) => b.toString(16)).join(" ")}`);
  if (!res.ok) throw new Error("unreachable");
  assert.equal(res.insns.length, 1);
  return res.insns[0]!;
}

function makeFlowState(opts: {
  regs?: Partial<Record<string, RegVal>>;
  lenLo?: number;
  lenHi?: number;
  lengthRegion?: string;
  regions?: RegionState[];
  dfUnknown?: true;
}): FlowState {
  const regs: RegVal[] = new Array<RegVal>(DEFAULT_ARCH.gprCount).fill(topVal());
  if (opts.regs !== undefined) {
    for (const [name, val] of Object.entries(opts.regs)) {
      const idx = archGprIndex(DEFAULT_ARCH, name);
      assert.ok(idx >= 0, `unknown x64 reg ${name}`);
      if (val !== undefined) regs[idx] = val;
    }
  }
  const state: FlowState = {
    regs,
    lenLo: opts.lenLo ?? 0,
    lenHi: opts.lenHi ?? 4096,
    lengthRegion: opts.lengthRegion ?? "buf",
    regions: opts.regions ?? [
      { id: "buf", lenLo: opts.lenLo ?? 0, lenHi: opts.lenHi ?? 4096, writable: false, related: true, drivers: [], baseAlign: 8 },
      { id: "out", lenLo: opts.lenLo ?? 0, lenHi: opts.lenHi ?? 4096, writable: true, related: true, drivers: [], baseAlign: 8 },
    ],
    frame: emptyFrame(),
    flags: null,
    written: noWritten(DEFAULT_ARCH.gprCount),
  };
  if (opts.dfUnknown === true) {
    state.dfUnknown = true;
  }
  return state;
}

function stepBothEngines(state: FlowState, insn: DecodedInsn): FlowState {
  const nativeRes = applyInsn(state, insn, LEAF_PROFILE);
  assert.equal(nativeRes.ok, true, `applyInsn failed on ${insn.opName}`);
  if (!nativeRes.ok) throw new Error("unreachable");

  const lifted = liftAndCheckX64([insn]);
  assert.equal(lifted.ok, true, `liftAndCheckX64 failed on ${insn.opName}`);
  if (!lifted.ok) throw new Error("unreachable");

  const irStep = makeIrStepInsnX64(lifted.lifted);
  const irRes = irStep(state, insn, LEAF_PROFILE);
  assert.equal(irRes.ok, true, `makeIrStepInsnX64 failed on ${insn.opName}`);
  if (!irRes.ok) throw new Error("unreachable");

  assert.equal(
    equalState(nativeRes.state, irRes.state),
    true,
    `transfer.ts and transfer-ir.ts disagreed on ${insn.bytesHex} (${insn.opName})`,
  );
  return nativeRes.state;
}

test("parseX64StringOp classifies all 5 families x 4 widths x valid prefixes and rejects malformed forms", () => {
  const cases: readonly {
    bytes: readonly number[];
    family: "movs" | "stos" | "lods" | "scas" | "cmps";
    prefix: "none" | "rep" | "repe" | "repne";
    elementBytes: 1 | 2 | 4 | 8;
    earlyStop: boolean;
  }[] = [
    // movs
    { bytes: [0xa4], family: "movs", prefix: "none", elementBytes: 1, earlyStop: false },
    { bytes: [0xf3, 0xa4], family: "movs", prefix: "rep", elementBytes: 1, earlyStop: false },
    { bytes: [0xf3, 0x66, 0xa5], family: "movs", prefix: "rep", elementBytes: 2, earlyStop: false },
    { bytes: [0x66, 0xf3, 0xa5], family: "movs", prefix: "rep", elementBytes: 2, earlyStop: false },
    { bytes: [0xf3, 0xa5], family: "movs", prefix: "rep", elementBytes: 4, earlyStop: false },
    { bytes: [0xf3, 0x48, 0xa5], family: "movs", prefix: "rep", elementBytes: 8, earlyStop: false },
    // stos
    { bytes: [0xaa], family: "stos", prefix: "none", elementBytes: 1, earlyStop: false },
    { bytes: [0xf3, 0xaa], family: "stos", prefix: "rep", elementBytes: 1, earlyStop: false },
    { bytes: [0xf3, 0x66, 0xab], family: "stos", prefix: "rep", elementBytes: 2, earlyStop: false },
    { bytes: [0xf3, 0xab], family: "stos", prefix: "rep", elementBytes: 4, earlyStop: false },
    { bytes: [0xf3, 0x48, 0xab], family: "stos", prefix: "rep", elementBytes: 8, earlyStop: false },
    // lods
    { bytes: [0xac], family: "lods", prefix: "none", elementBytes: 1, earlyStop: false },
    { bytes: [0xf3, 0xac], family: "lods", prefix: "rep", elementBytes: 1, earlyStop: false },
    { bytes: [0xf3, 0x66, 0xad], family: "lods", prefix: "rep", elementBytes: 2, earlyStop: false },
    { bytes: [0xf3, 0xad], family: "lods", prefix: "rep", elementBytes: 4, earlyStop: false },
    { bytes: [0xf3, 0x48, 0xad], family: "lods", prefix: "rep", elementBytes: 8, earlyStop: false },
    // scas
    { bytes: [0xae], family: "scas", prefix: "none", elementBytes: 1, earlyStop: false },
    { bytes: [0xf3, 0xae], family: "scas", prefix: "repe", elementBytes: 1, earlyStop: true },
    { bytes: [0xf2, 0xae], family: "scas", prefix: "repne", elementBytes: 1, earlyStop: true },
    { bytes: [0xf2, 0x66, 0xaf], family: "scas", prefix: "repne", elementBytes: 2, earlyStop: true },
    { bytes: [0xf2, 0xaf], family: "scas", prefix: "repne", elementBytes: 4, earlyStop: true },
    { bytes: [0xf2, 0x48, 0xaf], family: "scas", prefix: "repne", elementBytes: 8, earlyStop: true },
    // cmps
    { bytes: [0xa6], family: "cmps", prefix: "none", elementBytes: 1, earlyStop: false },
    { bytes: [0xf3, 0xa6], family: "cmps", prefix: "repe", elementBytes: 1, earlyStop: true },
    { bytes: [0xf2, 0xa6], family: "cmps", prefix: "repne", elementBytes: 1, earlyStop: true },
    { bytes: [0xf3, 0x66, 0xa7], family: "cmps", prefix: "repe", elementBytes: 2, earlyStop: true },
    { bytes: [0xf3, 0xa7], family: "cmps", prefix: "repe", elementBytes: 4, earlyStop: true },
    { bytes: [0xf3, 0x48, 0xa7], family: "cmps", prefix: "repe", elementBytes: 8, earlyStop: true },
  ];

  for (const tc of cases) {
    const insn = decodeOneX64(tc.bytes);
    const spec = parseX64StringOp(insn);
    assert.ok(spec !== null, `expected valid spec for ${insn.bytesHex}`);
    assert.equal(spec.family, tc.family);
    assert.equal(spec.prefix, tc.prefix);
    assert.equal(spec.elementBytes, tc.elementBytes);
    assert.equal(spec.earlyStop, tc.earlyStop);
    assert.equal(spec.usesRcx, tc.prefix !== "none");
  }

  // Negative parser cases (crafted / mutated DecodedInsn must fail closed).
  const validRepMovsb = decodeOneX64([0xf3, 0xa4]);
  assert.equal(parseX64StringOp({ ...validRepMovsb, addr32: true }), null);
  assert.equal(parseX64StringOp({ ...validRepMovsb, lockPrefix: true }), null);
  assert.equal(parseX64StringOp({ ...validRepMovsb, bytesHex: "f2 a4" }), null); // f2 invalid on movs
  assert.equal(parseX64StringOp({ ...validRepMovsb, bytesHex: "64 f3 a4" }), null); // segment override
  assert.equal(parseX64StringOp({ ...validRepMovsb, bytesHex: "67 f3 a4" }), null); // addr32 prefix byte
  assert.equal(parseX64StringOp({ ...validRepMovsb, bytesHex: "f3 66 48 a5", opName: "movsq", opWidth: 64 }), null);
  assert.equal(parseX64StringOp({ ...validRepMovsb, opWidth: 64 }), null); // width mismatch
  assert.equal(parseX64StringOp({ ...validRepMovsb, readsRegs: ["rsi", "rdi"] }), null); // rcx metadata mismatch
  assert.equal(parseX64StringOp(decodeOneX64([0x90])), null); // non-string nop
});

test("DF=0 helpers and FlowState dfUnknown lattice join/step fail closed", () => {
  const cld = decodeOneX64([0xfc]);
  const std = decodeOneX64([0xfd]);
  const popfq = decodeOneX64([0x9d]);
  const nop = decodeOneX64([0x90]);

  assert.equal(isDirectionFlagResetInsn(cld), true);
  assert.equal(maySetDirectionFlagInsn(cld), false);
  assert.equal(maySetDirectionFlagInsn(std), true);
  assert.equal(maySetDirectionFlagInsn(popfq), true);
  assert.equal(maySetDirectionFlagInsn(nop), false);

  assert.equal(stepDirectionFlagZero(true, std), false);
  assert.equal(stepDirectionFlagZero(false, nop), false);
  assert.equal(stepDirectionFlagZero(false, cld), true);
  assert.equal(joinDirectionFlagZero(true, true), true);
  assert.equal(joinDirectionFlagZero(true, false), false);

  const sClean = makeFlowState({});
  const sAfterStd = stepBothEngines(sClean, std);
  assert.equal(sAfterStd.dfUnknown, true);

  const sJoined = joinState(sClean, sAfterStd);
  assert.ok(sJoined !== null);
  assert.equal(sJoined.dfUnknown, true);
  assert.equal(stateLeq(sClean, sAfterStd), true);
  assert.equal(stateLeq(sAfterStd, sClean), false);

  const sAfterCld = stepBothEngines(sAfterStd, cld);
  assert.equal(sAfterCld.dfUnknown, undefined);
});

test("checkX64StringSpatialBounds proves valid Xplat-style stack/scratch/alloc/rodata string ops", () => {
  const movsqSpec = parseX64StringOp(decodeOneX64([0xf3, 0x48, 0xa5]))!;
  const resCopy = checkX64StringSpatialBounds({
    spec: movsqSpec,
    dfGuaranteedZero: true,
    count: { lo: 4, hi: 8 },
    src: [
      {
        regionName: "rodata",
        live: true,
        nullable: false,
        readable: true,
        writable: false,
        offLo: 0,
        offHi: 16,
        regionLo: 0,
        regionEndLo: 128,
        regionEndHi: 128,
      },
    ],
    dst: [
      {
        regionName: "stack",
        live: true,
        nullable: false,
        readable: true,
        writable: true,
        offLo: -128,
        offHi: -128,
        regionLo: -128,
        regionEndLo: 0,
        regionEndHi: 0,
        excludedRanges: [{ lo: -16, hi: -8, label: "saved rbx slot" }],
      },
    ],
  });
  assert.equal(resCopy.ok, true);
  if (!resCopy.ok) return;
  assert.equal(resCopy.byteLenLo, 32);
  assert.equal(resCopy.byteLenHi, 64);
  assert.deepEqual(resCopy.post.rcx, { kind: "interval", lo: 0, hi: 0 });
  assert.deepEqual(resCopy.post.srcDelta, { kind: "interval", lo: 32, hi: 64 });
  assert.deepEqual(resCopy.post.dstDelta, { kind: "interval", lo: 32, hi: 64 });
  assert.equal(resCopy.post.writesMemory, true);
  assert.equal(resCopy.post.clobbersFlags, false);
  // Exact start on stack [-128, -128] with byteLenLo=32 guarantees [-128, -96) initialized.
  assert.equal(resCopy.accesses.length, 2);
  assert.equal(resCopy.accesses[1]!.role, "dst-write");
  assert.equal(resCopy.accesses[1]!.accessLo, -128);
  assert.equal(resCopy.accesses[1]!.accessHi, -64);
  assert.equal(resCopy.accesses[1]!.guaranteedLo, -128);
  assert.equal(resCopy.accesses[1]!.guaranteedHi, -96);

  // Zero-count `rep stosb` at exact end-of-buffer pointer is spatially safe (0 bytes written).
  const stosbSpec = parseX64StringOp(decodeOneX64([0xf3, 0xaa]))!;
  const resZero = checkX64StringSpatialBounds({
    spec: stosbSpec,
    dfGuaranteedZero: true,
    count: { lo: 0, hi: 0 },
    dst: [
      {
        regionName: "scratch",
        live: true,
        nullable: false,
        readable: true,
        writable: true,
        offLo: 65536,
        offHi: 65536,
        regionLo: 0,
        regionEndLo: 65536,
        regionEndHi: 65536,
      },
    ],
  });
  assert.equal(resZero.ok, true);

  // `repne scasb` with `lo >= 1` tightens post-state `rcx` to `[0, hi - 1]` and `dstDelta` to `[1, hi]`.
  const scasbSpec = parseX64StringOp(decodeOneX64([0xf2, 0xae]))!;
  const resScan = checkX64StringSpatialBounds({
    spec: scasbSpec,
    dfGuaranteedZero: true,
    count: { lo: 1, hi: 32 },
    dst: [
      {
        regionName: "rodata",
        live: true,
        nullable: false,
        readable: true,
        writable: false,
        offLo: 0,
        offHi: 0,
        regionLo: 0,
        regionEndLo: 64,
        regionEndHi: 64,
      },
    ],
  });
  assert.equal(resScan.ok, true);
  if (!resScan.ok) return;
  assert.deepEqual(resScan.post.rcx, { kind: "interval", lo: 0, hi: 31 });
  assert.deepEqual(resScan.post.dstDelta, { kind: "interval", lo: 1, hi: 32 });
  assert.equal(resScan.post.clobbersFlags, true);
  assert.equal(resScan.post.writesMemory, false);
});

test("checkX64StringSpatialBounds refuses every unsound case fail-closed", () => {
  const movsbSpec = parseX64StringOp(decodeOneX64([0xf3, 0xa4]))!;
  const movsqSpec = parseX64StringOp(decodeOneX64([0xf3, 0x48, 0xa5]))!;
  const okSrc: X64StringPtrRegionBound = {
    regionName: "buf",
    live: true,
    nullable: false,
    readable: true,
    writable: false,
    offLo: 0,
    offHi: 0,
    regionLo: 0,
    regionEndLo: 64,
    regionEndHi: 64,
  };
  const okDst: X64StringPtrRegionBound = {
    regionName: "scratch",
    live: true,
    nullable: false,
    readable: true,
    writable: true,
    offLo: 0,
    offHi: 0,
    regionLo: 0,
    regionEndLo: 64,
    regionEndHi: 64,
  };

  // 1. Missing DF=0 guarantee
  const rDf = checkX64StringSpatialBounds({
    spec: movsbSpec,
    dfGuaranteedZero: false,
    count: { lo: 0, hi: 16 },
    src: [okSrc],
    dst: [okDst],
  });
  assert.equal(rDf.ok, false);
  if (!rDf.ok) assert.equal(rDf.code, "df-not-guaranteed-zero");

  // 2. Unbounded / negative count
  const rNullCount = checkX64StringSpatialBounds({
    spec: movsbSpec,
    dfGuaranteedZero: true,
    count: null,
    src: [okSrc],
    dst: [okDst],
  });
  assert.equal(rNullCount.ok, false);
  if (!rNullCount.ok) assert.equal(rNullCount.code, "unbounded-count");

  const rNegCount = checkX64StringSpatialBounds({
    spec: movsbSpec,
    dfGuaranteedZero: true,
    count: { lo: -1, hi: 8 },
    src: [okSrc],
    dst: [okDst],
  });
  assert.equal(rNegCount.ok, false);
  if (!rNegCount.ok) assert.equal(rNegCount.code, "unbounded-count");

  // 3. Multiplication overflow (`0x40000000 * 8 > MAX_TRACKED`)
  const rMulWrap = checkX64StringSpatialBounds({
    spec: movsqSpec,
    dfGuaranteedZero: true,
    count: { lo: 0, hi: 0x40000000 },
    src: [okSrc],
    dst: [okDst],
  });
  assert.equal(rMulWrap.ok, false);
  if (!rMulWrap.ok) assert.equal(rMulWrap.code, "count-overflow");

  // 4. Write to read-only region
  const rRo = checkX64StringSpatialBounds({
    spec: movsbSpec,
    dfGuaranteedZero: true,
    count: { lo: 1, hi: 8 },
    src: [okSrc],
    dst: [okSrc],
  });
  assert.equal(rRo.ok, false);
  if (!rRo.ok) assert.equal(rRo.code, "region-permission");

  // 5. Freed / unlive allocation
  const rFreed = checkX64StringSpatialBounds({
    spec: movsbSpec,
    dfGuaranteedZero: true,
    count: { lo: 1, hi: 8 },
    src: [okSrc],
    dst: [{ ...okDst, live: false }],
  });
  assert.equal(rFreed.ok, false);
  if (!rFreed.ok) assert.equal(rFreed.code, "unlive-region");

  // 6. Nullable pointer
  const rNullPtr = checkX64StringSpatialBounds({
    spec: movsbSpec,
    dfGuaranteedZero: true,
    count: { lo: 1, hi: 8 },
    src: [{ ...okSrc, nullable: true }],
    dst: [okDst],
  });
  assert.equal(rNullPtr.ok, false);
  if (!rNullPtr.ok) assert.equal(rNullPtr.code, "nullable-pointer");

  // 7. Off-by-one OOB and element-width OOB (`rep movsq` with `rcx = 9` needs 72 > 64 bytes)
  const rOffBy1 = checkX64StringSpatialBounds({
    spec: movsbSpec,
    dfGuaranteedZero: true,
    count: { lo: 65, hi: 65 },
    src: [okSrc],
    dst: [okDst],
  });
  assert.equal(rOffBy1.ok, false);
  if (!rOffBy1.ok) assert.equal(rOffBy1.code, "bounds-out-of-range");

  const rWidthOob = checkX64StringSpatialBounds({
    spec: movsqSpec,
    dfGuaranteedZero: true,
    count: { lo: 9, hi: 9 },
    src: [okSrc],
    dst: [okDst],
  });
  assert.equal(rWidthOob.ok, false);
  if (!rWidthOob.ok) assert.equal(rWidthOob.code, "bounds-out-of-range");

  // 8. Stack write overlapping saved callee-saved register slot
  const rOverlap = checkX64StringSpatialBounds({
    spec: movsbSpec,
    dfGuaranteedZero: true,
    count: { lo: 16, hi: 24 },
    src: [okSrc],
    dst: [
      {
        regionName: "stack",
        live: true,
        nullable: false,
        readable: true,
        writable: true,
        offLo: -32,
        offHi: -32,
        regionLo: -64,
        regionEndLo: 0,
        regionEndHi: 0,
        excludedRanges: [{ lo: -16, hi: -8, label: "saved r12 slot" }],
      },
    ],
  });
  assert.equal(rOverlap.ok, false);
  if (!rOverlap.ok) assert.equal(rOverlap.code, "excluded-slot-overlap");

  // 9. Uninitialized stack read under strictReadSafety callback
  const rUninit = checkX64StringSpatialBounds({
    spec: movsbSpec,
    dfGuaranteedZero: true,
    count: { lo: 8, hi: 8 },
    src: [
      {
        ...okSrc,
        regionName: "stack",
        checkInitializedRange: (lo, hi) => `stack bytes [${String(lo)}, ${String(hi)}) uninitialized`,
      },
    ],
    dst: [okDst],
  });
  assert.equal(rUninit.ok, false);
  if (!rUninit.ok) assert.equal(rUninit.code, "uninitialized-read");

  // 10. Multi-candidate pointer where second candidate is OOB must fail closed
  const rMulti = checkX64StringSpatialBounds({
    spec: movsbSpec,
    dfGuaranteedZero: true,
    count: { lo: 1, hi: 32 },
    src: [okSrc],
    dst: [okDst, { ...okDst, regionName: "small", regionEndLo: 16, regionEndHi: 16 }],
  });
  assert.equal(rMulti.ok, false);
  if (!rMulti.ok) assert.equal(rMulti.code, "bounds-out-of-range");
});

test("checkX64StringBoundsFlow proves variable-length symbolic/walk/regLeq native bounds and rejects unsound cases", () => {
  const repMovsb = decodeOneX64([0xf3, 0xa4]);
  const repMovsq = decodeOneX64([0xf3, 0x48, 0xa5]);
  const repneScasb = decodeOneX64([0xf2, 0xae]);

  // Positive 1: `memcpy(out, buf, len)` with `rcx <= L` (`maxMinusLen = 0`)
  const sMemcpy = makeFlowState({
    lenLo: 0,
    lenHi: 4096,
    regs: {
      rsi: ptrVal(0, 0, null, "buf"),
      rdi: ptrVal(0, 0, null, "out"),
      rcx: intVal(0, 4096, 0, 0),
    },
  });
  const okMemcpy = checkX64StringBoundsFlow(sMemcpy, repMovsb);
  assert.equal(okMemcpy.ok, true);

  // Positive 2: walk-backed `rep movsb` after prefix advance (`off + rcx == L`, even though `offHi + rcxHi = 8192 > 4096`)
  const rcxIdx = archGprIndex(DEFAULT_ARCH, "rcx");
  const rdxIdx = archGprIndex(DEFAULT_ARCH, "rdx");
  const sWalk = makeFlowState({
    lenLo: 0,
    lenHi: 4096,
    regs: {
      rsi: ptrWalking(0, 4096, 0, [{ reg: rcxIdx, reg2: -1, coeff: 1, lenScale: 1, sum: 0 }], "buf"),
      rdi: ptrWalking(0, 4096, 0, [{ reg: rcxIdx, reg2: -1, coeff: 1, lenScale: 1, sum: 0 }], "out"),
      rcx: intVal(0, 4096, null, 0),
    },
  });
  const okWalk = checkX64StringBoundsFlow(sWalk, repMovsb);
  assert.equal(okWalk.ok, true);
  if (okWalk.ok) {
    assert.equal(okWalk.accesses[0]!.accessHi, 4096);
    assert.equal(okWalk.accesses[1]!.accessHi, 4096);
  }

  // Positive 3: `regLeq`-backed `rep movsb` (`ptr + rdx == L` and `rcx <= rdx`)
  const sRegLeq = makeFlowState({
    lenLo: 0,
    lenHi: 4096,
    regs: {
      rsi: ptrWalking(0, 4096, 0, [{ reg: rdxIdx, reg2: -1, coeff: 1, lenScale: 1, sum: 0 }], "buf"),
      rdi: ptrWalking(0, 4096, 0, [{ reg: rdxIdx, reg2: -1, coeff: 1, lenScale: 1, sum: 0 }], "out"),
      rdx: intVal(0, 4096, null, 0),
      rcx: intVal(0, 4096, null, null),
    },
  });
  addRegBound(sRegLeq, rcxIdx, rdxIdx, 0);
  assert.equal(checkX64StringBoundsFlow(sRegLeq, repMovsb).ok, true);

  // Positive 4: qword-scaled region (`spanScale = 8`, `rcx <= L`) with `rep movsq`
  const sQword = makeFlowState({
    lenLo: 0,
    lenHi: 512,
    regions: [
      { id: "buf", lenLo: 0, lenHi: 4096, writable: false, related: true, drivers: [], baseAlign: 8, spanScale: 8, spanBias: 0 },
      { id: "out", lenLo: 0, lenHi: 4096, writable: true, related: true, drivers: [], baseAlign: 8, spanScale: 8, spanBias: 0 },
    ],
    regs: {
      rsi: ptrVal(0, 0, null, "buf"),
      rdi: ptrVal(0, 0, null, "out"),
      rcx: intVal(0, 512, 0, 0),
    },
  });
  assert.equal(checkX64StringBoundsFlow(sQword, repMovsq).ok, true);

  // Negative 1: `rep movsq` on byte-scaled region (`spanScale = 1`) with `rcx <= L` must FAIL (needs 8*L bytes!)
  const badQword = checkX64StringBoundsFlow(sMemcpy, repMovsq);
  assert.equal(badQword.ok, false);
  if (!badQword.ok) assert.equal(badQword.code, "bounds-out-of-range");

  // Negative 2: `rcx <= L` on `buf` does NOT prove bounds on unrelated region `other`
  const sUnrelated = makeFlowState({
    lenLo: 0,
    lenHi: 4096,
    regions: [
      { id: "buf", lenLo: 0, lenHi: 4096, writable: false, related: true, drivers: [], baseAlign: 8 },
      { id: "other", lenLo: 0, lenHi: 4096, writable: true, related: false, drivers: [], baseAlign: 8 },
    ],
    regs: {
      rsi: ptrVal(0, 0, null, "buf"),
      rdi: ptrVal(0, 0, null, "other"),
      rcx: intVal(0, 4096, 0, 0),
    },
  });
  const badUnrelated = checkX64StringBoundsFlow(sUnrelated, repMovsb);
  assert.equal(badUnrelated.ok, false);
  if (!badUnrelated.ok) assert.equal(badUnrelated.code, "bounds-out-of-range");

  // Negative 3: `dfUnknown: true` fails closed
  const badDf = checkX64StringBoundsFlow({ ...sMemcpy, dfUnknown: true }, repMovsb);
  assert.equal(badDf.ok, false);
  if (!badDf.ok) assert.equal(badDf.code, "df-not-guaranteed-zero");

  // Negative 4: signed negative `rcx` or `top` fails closed
  const sNegRcx = makeFlowState({
    regs: { rsi: ptrVal(0, 0, null, "buf"), rdi: ptrVal(0, 0, null, "out"), rcx: sintVal(64, -8, -1) },
  });
  const badNeg = checkX64StringBoundsFlow(sNegRcx, repMovsb);
  assert.equal(badNeg.ok, false);
  if (!badNeg.ok) assert.equal(badNeg.code, "unbounded-count");

  // Negative 5: non-x86-64 arch fails closed
  const badArch = checkX64StringBoundsFlow(sMemcpy, repneScasb, AARCH64_ARCH);
  assert.equal(badArch.ok, false);
  if (!badArch.ok) assert.equal(badArch.code, "invalid-string-op");
});

test("transfer.ts and transfer-ir.ts match identically across all string ops and preserve/drop walks soundly", () => {
  const rcxIdx = archGprIndex(DEFAULT_ARCH, "rcx");
  const rdiIdx = archGprIndex(DEFAULT_ARCH, "rdi");
  const rsiIdx = archGprIndex(DEFAULT_ARCH, "rsi");
  const raxIdx = archGprIndex(DEFAULT_ARCH, "rax");
  const r8Idx = archGprIndex(DEFAULT_ARCH, "r8");

  // 1. `rep movsb`: `rcx = 0`, `rdi` & `rsi` advance, spills clobbered.
  const sMov = makeFlowState({
    lenLo: 32,
    lenHi: 64,
    regs: {
      rsi: ptrVal(0, 0, null, "buf"),
      rdi: ptrVal(0, 0, null, "out"),
      rcx: intVal(16, 32, null, 0),
    },
  });
  sMov.frame.slots.set(8, { kind: "spill", value: intVal(7, 7, null, null) });
  const afterMov = stepBothEngines(sMov, decodeOneX64([0xf3, 0xa4]));
  assert.equal(afterMov.frame.slots.size, 0, "memory-writing string op must clobber tracked spills");
  const rcxAfterMov = afterMov.regs[rcxIdx]!;
  assert.ok(isInt(rcxAfterMov) && rcxAfterMov.lo === 0 && rcxAfterMov.hi === 0 && rcxAfterMov.align === MAX_ALIGN);
  const rdiAfterMov = afterMov.regs[rdiIdx]!;
  assert.ok(isPtr(rdiAfterMov) && rdiAfterMov.offLo === 16 && rdiAfterMov.offHi === 32 && rdiAfterMov.maxOffMinusLen === 0);

  // 2. `repne scasb`: `rcx` stays bounded in `[0, hi - 1]` (never `0`!), `rdi` keeps its exact walk
  //    `rdi + 1 * rcx == L`, untouched `r8`'s stale walk on `rcx` is DROPPED, and spills survive (read-only)!
  const sScan = makeFlowState({
    lenLo: 1,
    lenHi: 4096,
    regs: {
      rdi: ptrWalking(0, 0, null, [{ reg: rcxIdx, reg2: -1, coeff: 1, lenScale: 1, sum: 0 }], "buf"),
      r8: ptrWalking(0, 0, null, [{ reg: rcxIdx, reg2: -1, coeff: 1, lenScale: 1, sum: 0 }], "buf"),
      rcx: intVal(1, 4096, 0, 0),
    },
  });
  sScan.frame.slots.set(8, { kind: "spill", value: intVal(42, 42, null, null) });
  const afterScan = stepBothEngines(sScan, decodeOneX64([0xf2, 0xae]));
  assert.equal(afterScan.frame.slots.size, 1, "read-only repne scasb keeps tracked spills");
  const rcxAfterScan = afterScan.regs[rcxIdx]!;
  assert.ok(isInt(rcxAfterScan) && rcxAfterScan.lo === 0 && rcxAfterScan.hi === 4095 && rcxAfterScan.maxMinusLen === -1);
  const rdiAfterScan = afterScan.regs[rdiIdx]!;
  assert.ok(isPtr(rdiAfterScan) && rdiAfterScan.offLo === 1 && rdiAfterScan.offHi === 4096);
  assert.equal(rdiAfterScan.walks.length, 1, "rdi must preserve exact rdi + 1*rcx == L walk");
  assert.equal(rdiAfterScan.walks[0]!.reg, rcxIdx);
  const r8AfterScan = afterScan.regs[r8Idx]!;
  assert.ok(isPtr(r8AfterScan) && r8AfterScan.walks.length === 0, "untouched r8 must drop stale walk on rcx");
  // Chained second `repne scasb` is IMMEDIATELY provably in bounds using the preserved walk!
  assert.equal(checkX64StringBoundsFlow(afterScan, decodeOneX64([0xf2, 0xae])).ok, true);

  // 3. `rep lodsd` (`lo >= 1` => `rax` in `[0, MAX_TRACKED]`; `lo === 0` => `rax = top`).
  const sLodsNonEmpty = makeFlowState({
    lenLo: 16,
    lenHi: 16,
    regs: { rsi: ptrVal(0, 0, null, "buf"), rcx: intVal(1, 4, null, null) },
  });
  const afterLods1 = stepBothEngines(sLodsNonEmpty, decodeOneX64([0xf3, 0xad]));
  const rax1 = afterLods1.regs[raxIdx]!;
  assert.ok(isInt(rax1) && rax1.lo === 0 && rax1.hi === MAX_TRACKED);
  const rsi1 = afterLods1.regs[rsiIdx]!;
  assert.ok(isPtr(rsi1) && rsi1.offLo === 4 && rsi1.offHi === 16);

  const sLodsMaybeEmpty = makeFlowState({
    lenLo: 16,
    lenHi: 16,
    regs: { rsi: ptrVal(0, 0, null, "buf"), rcx: intVal(0, 4, null, null) },
  });
  const afterLods0 = stepBothEngines(sLodsMaybeEmpty, decodeOneX64([0xf3, 0xad]));
  assert.equal(afterLods0.regs[raxIdx]!.tag, "top");

  // 4. Unprefixed `stosq`: `rcx` untouched, `rdi` advances by exact `+8`.
  const sStosq = makeFlowState({
    lenLo: 64,
    lenHi: 64,
    regs: { rdi: ptrVal(8, 8, null, "out"), rcx: intVal(99, 99, null, null) },
  });
  const afterStosq = stepBothEngines(sStosq, decodeOneX64([0x48, 0xab]));
  const rcxUnchanged = afterStosq.regs[rcxIdx]!;
  assert.ok(isInt(rcxUnchanged) && rcxUnchanged.lo === 99 && rcxUnchanged.hi === 99);
  const rdiUnprefixed = afterStosq.regs[rdiIdx]!;
  assert.ok(isPtr(rdiUnprefixed) && rdiUnprefixed.offLo === 16 && rdiUnprefixed.offHi === 16);

  // 4b. Unprefixed `lodsb`: overwrites `rax`, so any walk on `rsi` referencing `rax` (as `reg`
  //     or `reg2`) MUST be dropped, while a walk on untouched `rdx` shifts its sum by `+1`.
  const rdxIdx = archGprIndex(DEFAULT_ARCH, "rdx");
  const sLodsbWalk = makeFlowState({
    lenLo: 16,
    lenHi: 64,
    regs: {
      rsi: ptrWalking(
        0,
        0,
        null,
        [
          { reg: raxIdx, reg2: -1, coeff: 1, lenScale: 1, sum: 0 },
          { reg: rdxIdx, reg2: raxIdx, coeff: 1, lenScale: 1, sum: 0 },
          { reg: rdxIdx, reg2: -1, coeff: 1, lenScale: 1, sum: 0 },
        ],
        "buf",
      ),
      rax: intVal(16, 64, 0, 0),
      rdx: intVal(16, 64, 0, 0),
    },
  });
  const afterLodsbWalk = stepBothEngines(sLodsbWalk, decodeOneX64([0xac]));
  assert.equal(afterLodsbWalk.regs[raxIdx]!.tag, "top");
  const rsiAfterLodsb = afterLodsbWalk.regs[rsiIdx]!;
  assert.ok(isPtr(rsiAfterLodsb) && rsiAfterLodsb.offLo === 1 && rsiAfterLodsb.offHi === 1);
  assert.equal(
    rsiAfterLodsb.walks.some((w) => w.reg === raxIdx || w.reg2 === raxIdx),
    false,
    "unprefixed lodsb must drop walks referencing overwritten rax",
  );
  assert.equal(
    rsiAfterLodsb.walks.some((w) => w.reg === rdxIdx && w.reg2 < 0 && w.sum === 1),
    true,
    "unprefixed lodsb preserves walks on untouched rdx shifted by +1",
  );

  // 5. Unknown DF (`std` before `rep movsb`): both engines degrade `rcx`/`rdi`/`rsi` to `topVal()`.
  const sDirtyDf = stepBothEngines(sMov, decodeOneX64([0xfd]));
  const afterDirtyMov = stepBothEngines(sDirtyDf, decodeOneX64([0xf3, 0xa4]));
  assert.equal(afterDirtyMov.regs[rcxIdx]!.tag, "top");
  assert.equal(afterDirtyMov.regs[rdiIdx]!.tag, "top");
  assert.equal(afterDirtyMov.regs[rsiIdx]!.tag, "top");

  // 6. `repe cmpsq` parity across both engines.
  const sCmps = makeFlowState({
    lenLo: 64,
    lenHi: 64,
    regs: {
      rsi: ptrVal(0, 0, null, "buf"),
      rdi: ptrVal(0, 0, null, "out"),
      rcx: intVal(0, 8, null, null),
    },
  });
  const afterCmps = stepBothEngines(sCmps, decodeOneX64([0xf3, 0x48, 0xa7]));
  const rcxCmps = afterCmps.regs[rcxIdx]!;
  assert.ok(isInt(rcxCmps) && rcxCmps.lo === 0 && rcxCmps.hi === 8);
});

test("native verifyLeaf still refuses rep string instructions until explicitly admitted in policy", () => {
  // `f3 a4 c3` = `rep movsb; ret`
  const res = verifyLeaf([0xf3, 0xa4, 0xc3], LEAF_PROFILE);
  assert.equal(res.ok, false);
  assert.equal(res.code, "opcode-not-allowed");
});
