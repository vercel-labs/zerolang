/**
 * Fail-closed inductive invariant certifiers for catalog verification:
 *   1. Read-only 3-cycle polygon clipping loops (`certifyThreeCycleClip`)
 *   2. DFS binary-tree worklist + disjoint range-partitioning builders (`certifyDfsBvhBuild`)
 *
 * Every certifier checks every mathematical precondition directly against the decoded
 * instructions and CFG. If any precondition is missing or perturbed, it returns `null`
 * so the caller fails closed.
 */
import { archNormalizeReg, type ArchDescriptor } from "../arch/descriptor.ts";
import type { DecodedInsn } from "../arch/insn.ts";
import type { RoutineContract } from "./schema.ts";
import { dominates, type Cfg, type NaturalLoop } from "../verify/cfg.ts";

export type ThreeCycleClipCert = {
  loopHeader: number;
  inPtrReg: string;
  outParamReg: string;
  outPtrReg: string;
  cntReg: string;
  cReg: string;
  stepBytes: number;
  /** Exact instruction indices of the 2 verified output stores. */
  emit0WriteIdx: number;
  emit1WriteIdx: number;
  /** Maximum offset reached by `outPtrReg` at any store inside the loop (before step). */
  maxStoreOff: number;
  /** Maximum offset of `outPtrReg` at loop exit (and maximum `cntReg` at exit). */
  maxExitOff: number;
  maxExitCount: number;
};

/**
 * Certifies a 3-iteration loop over a read-only 3-vertex input buffer where each edge
 * `(i, (i+1)%3)` evaluates the same pure boolean predicate `P(i)` on vertex `i` and `P((i+1)%3)`
 * on vertex `(i+1)%3`, emitting a vertex (`outPtr += step, cnt++`) when `P(i) == 1` and
 * emitting an edge crossing (`outPtr += step, cnt++`) when `P(i) != P((i+1)%3)`.
 *
 * On any 3-cycle `(p0, p1, p2) in {0,1}^3`:
 *   total emissions = sum(p_i) + #{i : p_i != p_{(i+1)%3}} <= 4.
 */
export function certifyThreeCycleClip(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  contract: RoutineContract,
): ThreeCycleClipCert | null {
  if (arch.id !== "linux-x86_64" || cfg.loops.length !== 1) return null;
  const loop = cfg.loops[0] as NaturalLoop;
  const headerInsn = insns[loop.header] as DecodedInsn;

  // Header must be `cmp cReg, 3` followed by `jae exit`.
  if (
    headerInsn.opName !== "cmp" ||
    headerInsn.memAccess.length !== 0 ||
    headerInsn.dstReg === null ||
    headerInsn.srcReg !== null ||
    headerInsn.immediate !== 3
  ) {
    return null;
  }
  const cReg = archNormalizeReg(arch, headerInsn.dstReg);
  const guardInsn = insns[loop.header + 1];
  if (
    guardInsn === undefined ||
    guardInsn.opClass !== "jcc" ||
    guardInsn.condition !== "ae" ||
    guardInsn.branchTarget === null
  ) {
    return null;
  }
  const exitOff = guardInsn.branchTarget;
  // Exit target must be outside the loop body.
  let exitIdx = -1;
  for (let i = 0; i < insns.length; i++) {
    if ((insns[i] as DecodedInsn).offset === exitOff) {
      exitIdx = i;
      break;
    }
  }
  if (exitIdx < 0 || loop.body.indexOf(exitIdx) >= 0) return null;

  // Check pre-loop initialization: straight-line prologue with cReg = 0, cntReg = 0,
  // outPtrReg = param(outParam), and NO subsequent writes to cReg, cntReg, outPtrReg,
  // or inPtrReg before loop.header.
  for (let i = 0; i < loop.header; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opClass === "jcc" || insn.opClass === "jmp" || insn.opClass === "call" || insn.opClass === "ret") {
      return null;
    }
    if (i > 0) {
      const preds = cfg.pred[i] as number[];
      if (preds.length !== 1 || preds[0] !== i - 1) return null;
    }
  }
  let cInitIdx = -1;
  let cntInitIdx = -1;
  let outInitIdx = -1;
  let cntReg: string | null = null;
  let outPtrReg: string | null = null;
  let outParamReg: string | null = null;
  for (let i = 0; i < loop.header; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opName === "xor" && insn.dstReg !== null && insn.srcReg === insn.dstReg) {
      const r = archNormalizeReg(arch, insn.dstReg);
      if (r === cReg && cInitIdx < 0) cInitIdx = i;
      else if (cntReg === null) {
        cntReg = r;
        cntInitIdx = i;
      }
    } else if (insn.opName === "mov" && insn.dstReg !== null && insn.srcReg !== null && insn.memAccess.length === 0 && outInitIdx < 0) {
      outPtrReg = archNormalizeReg(arch, insn.dstReg);
      outParamReg = archNormalizeReg(arch, insn.srcReg);
      outInitIdx = i;
    }
  }
  if (cInitIdx < 0 || cntInitIdx < 0 || outInitIdx < 0 || cntReg === null || outPtrReg === null || outParamReg === null) {
    return null;
  }

  // Find read-only input ptr and writable output ptr in contract.
  let inPtrReg: string | null = null;
  let outFixedSpan: number | null = null;
  for (const p of contract.abi.params) {
    if (p.kind === "ptr" || p.kind === "struct_ptr") {
      if (p.reg === outParamReg) {
        if (p.span_bytes.op === "const") outFixedSpan = p.span_bytes.value;
      } else if (p.access === "read" && p.span_bytes.op === "const" && p.span_bytes.value === 48) {
        inPtrReg = p.reg;
      }
    }
  }
  if (inPtrReg === null || outFixedSpan === null) return null;

  // Verify no instruction in `[0 .. loop.header - 1]` overwrites `inPtrReg`, overwrites
  // `outParamReg` before `outInitIdx`, or modifies `outPtrReg`/`cReg`/`cntReg` after their init!
  for (let i = 0; i < loop.header; i++) {
    const insn = insns[i] as DecodedInsn;
    for (const w of insn.writesRegs) {
      const wn = archNormalizeReg(arch, w);
      if (wn === inPtrReg) return null;
      if (wn === outParamReg && i < outInitIdx) return null;
      if (wn === outPtrReg && i > outInitIdx) return null;
      if (wn === cReg && i > cInitIdx) return null;
      if (wn === cntReg && i > cntInitIdx) return null;
    }
  }

  // Verify exact loop-body dataflow and single-entry CFG structure:
  //   +0/+1: cmp cReg, 3; jae exit
  //   +2..+4: mov idx0, cReg; shl idx0, 4; movaps v0, [inPtr + idx0]
  //   +5..+10: lea idx1, [cReg+1]; cmp idx1, 3; jne +2; xor idx1, idx1; shl idx1, 4; movaps v1, [inPtr + idx1]
  //   +11..+12: identical pure XMM extraction v0 -> c0 and v1 -> c1
  //   +13..+15: xor b0, b0; ucomiss c0, rhs; setcc b0
  //   +16..+18: xor b1, b1; ucomiss c1, rhs; setcc b1  (same rhs, same setcc condition)
  //   +19..+20: test b0, b0; je guard1
  //   +21..+23: movaps [outPtr], ...; add outPtr, step; inc cnt
  //   guard1/+1: cmp b0, b1; je latch
  //   guard1+2..latch-1: pure straight-line math + single (movaps [outPtr], ...; add outPtr, step; inc cnt)
  //   latch/+1: inc cReg; jmp header
  const h = loop.header;
  if (h + 26 >= insns.length) return null;

  const isSingleFallthrough = (idx: number): boolean => {
    const preds = cfg.pred[idx] as number[];
    return preds.length === 1 && preds[0] === idx - 1;
  };

  const i2 = insns[h + 2] as DecodedInsn;   // mov idx0, cReg
  const i3 = insns[h + 3] as DecodedInsn;   // shl idx0, 4
  const i4 = insns[h + 4] as DecodedInsn;   // movaps v0, [inPtr + idx0]
  if (
    !isSingleFallthrough(h + 2) || !isSingleFallthrough(h + 3) || !isSingleFallthrough(h + 4) ||
    i2.opName !== "mov" || i2.dstReg === null || i2.srcReg === null || i2.memAccess.length !== 0 ||
    archNormalizeReg(arch, i2.srcReg) !== cReg ||
    i3.opName !== "shl" || i3.dstReg === null || archNormalizeReg(arch, i3.dstReg) !== archNormalizeReg(arch, i2.dstReg) || i3.immediate !== 4 ||
    i4.opClass !== "sse_mov" || i4.dstReg === null || i4.memAccess.length !== 1 ||
    i4.memAccess[0]!.kind !== "read" || i4.memAccess[0]!.base === null ||
    archNormalizeReg(arch, i4.memAccess[0]!.base) !== inPtrReg ||
    i4.memAccess[0]!.index === null || archNormalizeReg(arch, i4.memAccess[0]!.index) !== archNormalizeReg(arch, i2.dstReg) ||
    i4.memAccess[0]!.scale !== 1 || i4.memAccess[0]!.disp !== 0
  ) {
    return null;
  }
  const v0Xmm = i4.dstReg;

  const i5 = insns[h + 5] as DecodedInsn;   // lea idx1, [cReg + 1]
  const i6 = insns[h + 6] as DecodedInsn;   // cmp idx1, 3
  const i7 = insns[h + 7] as DecodedInsn;   // jne (h + 9)
  const i8 = insns[h + 8] as DecodedInsn;   // xor idx1, idx1
  const i9 = insns[h + 9] as DecodedInsn;   // shl idx1, 4
  const i10 = insns[h + 10] as DecodedInsn; // movaps v1, [inPtr + idx1]
  if (
    !isSingleFallthrough(h + 5) || !isSingleFallthrough(h + 6) || !isSingleFallthrough(h + 7) ||
    !isSingleFallthrough(h + 8) || !isSingleFallthrough(h + 10) ||
    i5.opName !== "lea" || i5.dstReg === null || i5.memAccess.length !== 1 ||
    i5.memAccess[0]!.base === null || archNormalizeReg(arch, i5.memAccess[0]!.base) !== cReg ||
    i5.memAccess[0]!.index !== null || i5.memAccess[0]!.disp !== 1
  ) {
    return null;
  }
  const idx1Reg = archNormalizeReg(arch, i5.dstReg);
  if (
    idx1Reg === cReg ||
    i6.opName !== "cmp" || i6.dstReg === null || archNormalizeReg(arch, i6.dstReg) !== idx1Reg || i6.immediate !== 3 ||
    i7.opClass !== "jcc" || i7.condition !== "ne" || i7.branchTarget !== i9.offset ||
    i8.opName !== "xor" || i8.dstReg === null || i8.srcReg !== i8.dstReg || archNormalizeReg(arch, i8.dstReg) !== idx1Reg ||
    i9.opName !== "shl" || i9.dstReg === null || archNormalizeReg(arch, i9.dstReg) !== idx1Reg || i9.immediate !== 4 ||
    i10.opClass !== "sse_mov" || i10.dstReg === null || i10.memAccess.length !== 1 ||
    i10.memAccess[0]!.kind !== "read" || i10.memAccess[0]!.base === null ||
    archNormalizeReg(arch, i10.memAccess[0]!.base) !== inPtrReg ||
    i10.memAccess[0]!.index === null || archNormalizeReg(arch, i10.memAccess[0]!.index) !== idx1Reg ||
    i10.memAccess[0]!.scale !== 1 || i10.memAccess[0]!.disp !== 0
  ) {
    return null;
  }
  const i9Preds = cfg.pred[h + 9] as number[];
  if (i9Preds.length !== 2 || i9Preds.indexOf(h + 7) < 0 || i9Preds.indexOf(h + 8) < 0) {
    return null;
  }
  const v1Xmm = i10.dstReg;
  if (v1Xmm === v0Xmm) return null;

  // Identical lane-0-overwriting coordinate extraction from v0 -> c0 and v1 -> c1.
  // Partial-lane moves that preserve lane 0 (e.g. `movlhps`, `movhps`, `movlps`) are strictly refused!
  const LANE0_EXTRACT_OPS: readonly string[] = ["movhlps", "movaps", "movups", "movdqa", "movdqu", "movss"];
  const i11 = insns[h + 11] as DecodedInsn;
  const i12 = insns[h + 12] as DecodedInsn;
  if (
    !isSingleFallthrough(h + 11) || !isSingleFallthrough(h + 12) ||
    i11.opName !== i12.opName ||
    LANE0_EXTRACT_OPS.indexOf(i11.opName) < 0 ||
    i11.memAccess.length !== 0 || i12.memAccess.length !== 0 ||
    i11.dstReg === null || i11.srcReg !== v0Xmm ||
    i12.dstReg === null || i12.srcReg !== v1Xmm ||
    i11.dstReg === i12.dstReg || i11.dstReg === v1Xmm
  ) {
    return null;
  }
  const c0Xmm = i11.dstReg;
  const c1Xmm = i12.dstReg;

  // Predicate 0 (`xor b0, b0; ucomiss c0, rhs; setcc b0`) and Predicate 1 (`xor b1, b1; ucomiss c1, rhs; setcc b1`).
  const i13 = insns[h + 13] as DecodedInsn;
  const i14 = insns[h + 14] as DecodedInsn;
  const i15 = insns[h + 15] as DecodedInsn;
  const i16 = insns[h + 16] as DecodedInsn;
  const i17 = insns[h + 17] as DecodedInsn;
  const i18 = insns[h + 18] as DecodedInsn;
  for (let k = h + 13; k <= h + 19; k++) {
    if (!isSingleFallthrough(k)) return null;
  }
  if (
    i13.opName !== "xor" || i13.dstReg === null || i13.srcReg !== i13.dstReg ||
    i14.opName !== "ucomiss" || i14.dstReg !== c0Xmm || i14.srcReg === null || i14.memAccess.length !== 0 ||
    i15.opName !== "setcc" || i15.dstReg === null ||
    archNormalizeReg(arch, i15.dstReg) !== archNormalizeReg(arch, i13.dstReg)
  ) {
    return null;
  }
  const rhsXmm = i14.srcReg;
  const b0 = archNormalizeReg(arch, i15.dstReg);
  const parts0 = i15.bytesHex.trim().split(" ");
  const opByte0 = parts0.length >= 2 ? (parts0[parts0.length - 2] ?? "") : "";
  if (
    opByte0.length === 0 ||
    i16.opName !== "xor" || i16.dstReg === null || i16.srcReg !== i16.dstReg ||
    i17.opName !== "ucomiss" || i17.dstReg !== c1Xmm || i17.srcReg !== rhsXmm || i17.memAccess.length !== 0 ||
    i18.opName !== "setcc" || i18.dstReg === null ||
    archNormalizeReg(arch, i18.dstReg) !== archNormalizeReg(arch, i16.dstReg)
  ) {
    return null;
  }
  const b1 = archNormalizeReg(arch, i18.dstReg);
  const parts1 = i18.bytesHex.trim().split(" ");
  const opByte1 = parts1.length >= 2 ? (parts1[parts1.length - 2] ?? "") : "";
  if (b0 === b1 || opByte0 !== opByte1) return null;
  if (rhsXmm === v0Xmm || rhsXmm === v1Xmm || rhsXmm === c0Xmm || rhsXmm === c1Xmm) return null;

  // Guard 0 (`test b0, b0; je guard1`) and Emission block 0 (`movaps [outPtr], ...; add outPtr, step; inc cnt`).
  const guard0Idx = h + 19;
  const jcc0Idx = h + 20;
  const w0Idx = h + 21;
  const add0Idx = h + 22;
  const inc0Idx = h + 23;
  const guard1Idx = h + 24;
  const jcc1Idx = h + 25;
  const g0 = insns[guard0Idx] as DecodedInsn;
  const j0 = insns[jcc0Idx] as DecodedInsn;
  const w0 = insns[w0Idx] as DecodedInsn;
  const a0 = insns[add0Idx] as DecodedInsn;
  const n0 = insns[inc0Idx] as DecodedInsn;
  const g1 = insns[guard1Idx] as DecodedInsn;
  const j1 = insns[jcc1Idx] as DecodedInsn;
  if (
    !isSingleFallthrough(jcc0Idx) || !isSingleFallthrough(w0Idx) || !isSingleFallthrough(add0Idx) || !isSingleFallthrough(inc0Idx) ||
    g0.opName !== "test" || g0.dstReg === null || g0.srcReg !== g0.dstReg || archNormalizeReg(arch, g0.dstReg) !== b0 ||
    j0.opClass !== "jcc" || j0.condition !== "e" || j0.branchTarget !== g1.offset ||
    w0.opClass !== "sse_mov" || w0.memAccess.length !== 1 ||
    w0.memAccess[0]!.kind !== "write" || w0.memAccess[0]!.base === null ||
    archNormalizeReg(arch, w0.memAccess[0]!.base) !== outPtrReg ||
    w0.memAccess[0]!.disp !== 0 || w0.memAccess[0]!.index !== null ||
    a0.opName !== "add" || a0.dstReg === null || archNormalizeReg(arch, a0.dstReg) !== outPtrReg ||
    a0.srcReg !== null || a0.immediate === null || a0.immediate <= 0 ||
    n0.opName !== "inc" || n0.dstReg === null || archNormalizeReg(arch, n0.dstReg) !== cntReg
  ) {
    return null;
  }
  const outPtrAddStep = a0.immediate;
  const g1Preds = cfg.pred[guard1Idx] as number[];
  if (g1Preds.length !== 2 || g1Preds.indexOf(jcc0Idx) < 0 || g1Preds.indexOf(inc0Idx) < 0) {
    return null;
  }

  // Guard 1 (`cmp b0, b1; je latch`).
  if (
    !isSingleFallthrough(jcc1Idx) ||
    g1.opName !== "cmp" || g1.dstReg === null || g1.srcReg === null ||
    !((archNormalizeReg(arch, g1.dstReg) === b0 && archNormalizeReg(arch, g1.srcReg) === b1) ||
      (archNormalizeReg(arch, g1.dstReg) === b1 && archNormalizeReg(arch, g1.srcReg) === b0)) ||
    j1.opClass !== "jcc" || j1.condition !== "e" || j1.branchTarget === null
  ) {
    return null;
  }

  // Locate latch (`inc cReg; jmp header`) at `j1.branchTarget`.
  let latchIdx = -1;
  for (let i = jcc1Idx + 1; i < insns.length; i++) {
    if ((insns[i] as DecodedInsn).offset === j1.branchTarget) {
      latchIdx = i;
      break;
    }
  }
  if (latchIdx < jcc1Idx + 4 || latchIdx + 1 >= insns.length) return null;
  const latchInc = insns[latchIdx] as DecodedInsn;
  const latchJmp = insns[latchIdx + 1] as DecodedInsn;
  if (
    latchInc.opName !== "inc" || latchInc.dstReg === null || archNormalizeReg(arch, latchInc.dstReg) !== cReg ||
    latchJmp.opClass !== "jmp" || latchJmp.branchTarget !== headerInsn.offset ||
    !isSingleFallthrough(latchIdx + 1)
  ) {
    return null;
  }
  const latchPreds = cfg.pred[latchIdx] as number[];
  if (latchPreds.length !== 2 || latchPreds.indexOf(jcc1Idx) < 0 || latchPreds.indexOf(latchIdx - 1) < 0) {
    return null;
  }

  // Verify emission block 1 (`jcc1Idx + 1 .. latchIdx - 1`): straight-line, no branches,
  // single store `[outPtr]` strictly BEFORE `add outPtr, step`, single `inc cnt`, and no
  // writes to `inPtrReg`, `rhsXmm`, `cReg`, `b0`, or `b1`.
  let emit1Writes = 0;
  let emit1Adds = 0;
  let emit1Incs = 0;
  let emit1WriteIdx = -1;
  let emit1AddIdx = -1;
  let emit1IncIdx = -1;
  for (let k = jcc1Idx + 1; k < latchIdx; k++) {
    if (!isSingleFallthrough(k)) return null;
    const insn = insns[k] as DecodedInsn;
    if (insn.opClass === "jcc" || insn.opClass === "jmp" || insn.opClass === "call" || insn.opClass === "ret") {
      return null;
    }
    if (insn.memAccess.length > 0) {
      if (
        insn.opClass === "sse_mov" &&
        insn.memAccess.length === 1 &&
        insn.memAccess[0]!.kind === "write" &&
        insn.memAccess[0]!.base !== null &&
        archNormalizeReg(arch, insn.memAccess[0]!.base) === outPtrReg &&
        insn.memAccess[0]!.disp === 0 &&
        insn.memAccess[0]!.index === null
      ) {
        emit1Writes += 1;
        emit1WriteIdx = k;
      } else {
        return null;
      }
    }
    for (const w of insn.writesRegs) {
      if (w === rhsXmm) return null;
      const wn = archNormalizeReg(arch, w);
      if (wn === inPtrReg || wn === cReg || wn === b0 || wn === b1) return null;
      if (wn === outPtrReg) {
        if (insn.opName !== "add" || insn.srcReg !== null || insn.immediate !== outPtrAddStep) return null;
        emit1Adds += 1;
        emit1AddIdx = k;
      } else if (wn === cntReg) {
        if (insn.opName !== "inc") return null;
        emit1Incs += 1;
        emit1IncIdx = k;
      }
    }
  }
  if (
    emit1Writes !== 1 ||
    emit1Adds !== 1 ||
    emit1Incs !== 1 ||
    emit1WriteIdx < 0 ||
    emit1AddIdx < 0 ||
    emit1IncIdx < 0 ||
    emit1WriteIdx >= emit1AddIdx
  ) {
    return null;
  }

  // Confirm the loop body contains ONLY `[h .. latchIdx + 1]` and no hidden extra instructions.
  const body = loop.body.slice().sort((a, b) => a - b);
  if (body.length !== latchIdx + 1 - h + 1 || body[0] !== h || body[body.length - 1] !== latchIdx + 1) {
    return null;
  }

  // Global write ban across the ENTIRE routine `[0 .. insns.length)`:
  // certificate-guarded registers may ONLY be written at their exact certified instruction indices!
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    for (const w of insn.writesRegs) {
      if (w === rhsXmm && i >= h && i <= latchIdx + 1) return null;
      const wn = archNormalizeReg(arch, w);
      if (wn === inPtrReg) return null;
      if (wn === outPtrReg && i !== outInitIdx && i !== add0Idx && i !== emit1AddIdx) return null;
      if (wn === cntReg && i !== cntInitIdx && i !== inc0Idx && i !== emit1IncIdx) return null;
      if (wn === cReg && i !== cInitIdx && i !== latchIdx) return null;
      if (wn === b0 && i >= h && i <= latchIdx + 1 && i !== h + 13 && i !== h + 15) return null;
      if (wn === b1 && i >= h && i <= latchIdx + 1 && i !== h + 16 && i !== h + 18) return null;
    }
  }

  // Exhaustively evaluate all 2^3 = 8 boolean assignments (p0, p1, p2) to confirm max emissions.
  let maxEmissions = 0;
  for (let mask = 0; mask < 8; mask++) {
    const p = [(mask >> 0) & 1, (mask >> 1) & 1, (mask >> 2) & 1];
    let emitted = 0;
    for (let i = 0; i < 3; i++) {
      const cur = p[i] as number;
      const nxt = p[(i + 1) % 3] as number;
      if (cur !== 0) emitted += 1;
      if (cur !== nxt) emitted += 1;
    }
    if (emitted > maxEmissions) maxEmissions = emitted;
  }

  const maxExitOff = maxEmissions * outPtrAddStep;
  const maxStoreOff = (maxEmissions - 1) * outPtrAddStep;
  if (maxExitOff > outFixedSpan) return null;

  return {
    loopHeader: loop.header,
    inPtrReg,
    outParamReg,
    outPtrReg,
    cntReg,
    cReg,
    stepBytes: outPtrAddStep,
    emit0WriteIdx: w0Idx,
    emit1WriteIdx,
    maxStoreOff,
    maxExitOff,
    maxExitCount: maxEmissions,
  };
}

export type DfsBvhBuildCert = {
  /** Outer worklist loop header instruction index. */
  loopHeader: number;
  /** Scratch/worklist pointer parameter register (e.g. "rcx"). */
  stackPtrReg: string;
  /** Worklist stack entry stride in bytes (e.g. 16). */
  stackStride: number;
  /** Maximum depth guard `D` (`cmp depthReg, D; jae`). */
  maxDepth: number;
  /** Stack pointer register (e.g. "r13"). */
  spReg: string;
  /** Node array pointer parameter register (e.g. "rdx"). */
  nodesPtrReg: string;
  /** Node stride in bytes (e.g. 32). */
  nodeStride: number;
  /** Allocated node counter register (e.g. "r12"). */
  nodeCountReg: string;
  /** Triangle count parameter register (e.g. "rsi"). */
  nParamReg: string;
  /** Instruction index of the stack-pop node load `mov nodeReg, [base]`. */
  popNodeLoadIdx: number;
  /** Instruction index of the stack-pop depth load `mov depthReg, [base+4]`. */
  popDepthLoadIdx: number;
  /** Instruction index of the node `first` load `mov firstReg, [base+0xc]`. */
  nodeFirstLoadIdx: number;
  /** Instruction index of the node `count` load `mov countReg, [base+0x1c]`. */
  nodeCountLoadIdx: number;
  /** Register receiving popped node index (e.g. "rbx"). */
  nodeIdxReg: string;
  /** Register receiving popped depth (e.g. "rbp"). */
  depthReg: string;
  /** Register receiving popped node's `first` (e.g. "r14"). */
  firstReg: string;
  /** Register receiving popped node's `count` (e.g. "r15"). */
  countReg: string;
  /** Instruction index of the depth guard `cmp depthReg, D`. */
  depthGuardIdx: number;
  /** Instruction index of the leaf-count guard `cmp countReg, 2`. */
  countGuardIdx: number;
  /** Maximum `sp` at loop header (`maxDepth + 1`, e.g. 63). */
  maxSpHeader: number;
  /** Maximum `sp` on the push path after `depth < maxDepth` (`maxDepth - 1`, e.g. 61). */
  maxSpPush: number;
  /** Unique non-back-edge predecessor entering `loopHeader`. */
  entryPredIdx: number;
  /** Exact instruction indices of the 4 verified pre-loop root init stores. */
  rootFirstIdx: number;
  rootCountIdx: number;
  rootStackNodeIdx: number;
  rootStackDepthIdx: number;
  /** Inclusive instruction index range of the 4 verified AABB + restore stores. */
  aabbStoreStart: number;
  aabbStoreEnd: number;
  /** Exact instruction indices of the 2 verified parent leaf-to-internal stores. */
  parentLeftIdx: number;
  parentCountZeroIdx: number;
  /** Inclusive instruction index range of the 4 verified child-node init stores. */
  childStoreStart: number;
  childStoreEnd: number;
  /** Inclusive instruction index range of the 4 verified worklist push stores. */
  pushStoreStart: number;
  pushStoreEnd: number;
};

/**
 * Certifies a DFS binary-tree builder worklist (such as `geom/bvh_build_sah`) against the
 * two inductive invariants:
 *   1. `forall i in [0, sp): stack[i].depth >= i` with `depth < D` guard before pushing 2
 *      entries at `depth + 1` -> `sp <= D + 1` at header, `sp <= D - 1` at push site.
 *   2. `nodeCount + 2 * sum_{k in stack}(node[k].count - 1) <= 2 * nParam - 1` with root
 *      `(first=0, count=nParam)`, `nodeCount=1`, and splits requiring `count >= 3`,
 *      `leftCount >= 1`, `rightCount = count - leftCount >= 1` -> every node index
 *      `< nodeCount <= 2 * nParam - 1` and every `(first, count)` satisfies
 *      `0 <= first`, `count >= 1`, `first + count <= nParam`.
 */
export function certifyDfsBvhBuild(
  arch: ArchDescriptor,
  insns: readonly DecodedInsn[],
  cfg: Cfg,
  contract: RoutineContract,
): DfsBvhBuildCert | null {
  if (arch.id !== "linux-x86_64" || cfg.loops.length === 0) return null;

  // Locate contract parameters: nodes_out (span = nParam * 64), scratch (fixedSpan >= 1024),
  // nParam (int, max <= 65535).
  let nodesPtrReg: string | null = null;
  let nParamReg: string | null = null;
  let stackPtrReg: string | null = null;
  let stackFixedSpan = 0;

  for (const p of contract.abi.params) {
    if (p.kind === "ptr") {
      if (p.span_bytes.op === "const" && p.access === "readwrite" && p.span_bytes.value >= 1024) {
        stackPtrReg = p.reg;
        stackFixedSpan = p.span_bytes.value;
      } else if (
        p.span_bytes.op === "mul" &&
        p.access === "write" &&
        p.span_bytes.a.op === "param" &&
        p.span_bytes.b.op === "const" &&
        p.span_bytes.b.value === 64
      ) {
        nodesPtrReg = p.reg;
        nParamReg = p.span_bytes.a.reg;
      }
    }
  }
  if (nodesPtrReg === null || nParamReg === null || stackPtrReg === null) return null;

  // Find outer worklist loop: header is `test spReg, spReg; je exit; dec spReg`.
  let loopHeader = -1;
  let spReg: string | null = null;
  let headerLoops: NaturalLoop[] = [];
  for (const loop of cfg.loops) {
    const h = insns[loop.header] as DecodedInsn;
    const h1 = insns[loop.header + 1];
    const h2 = insns[loop.header + 2];
    if (
      h.opName === "test" &&
      h.dstReg !== null &&
      h.srcReg === h.dstReg &&
      h1 !== undefined &&
      h1.opClass === "jcc" &&
      h1.condition === "e" &&
      h2 !== undefined &&
      h2.opName === "dec" &&
      h2.dstReg !== null &&
      archNormalizeReg(arch, h2.dstReg) === archNormalizeReg(arch, h.dstReg)
    ) {
      // Pick the outermost such loop (smallest header index).
      if (loopHeader < 0 || loop.header < loopHeader) {
        loopHeader = loop.header;
        spReg = archNormalizeReg(arch, h.dstReg);
      }
    }
  }
  if (loopHeader < 0 || spReg === null) return null;
  for (const loop of cfg.loops) {
    if (loop.header === loopHeader) headerLoops.push(loop);
  }
  const loopBodySet = new Set<number>();
  for (const loop of headerLoops) {
    for (const idx of loop.body) loopBodySet.add(idx);
  }

  // Require a single non-back-edge entry predecessor into `loopHeader`.
  const headerBackSet = new Set<number>();
  for (const loop of headerLoops) {
    for (const b of loop.backs) headerBackSet.add(b);
  }
  const entryPreds: number[] = [];
  for (const p of cfg.pred[loopHeader] as number[]) {
    if (!headerBackSet.has(p)) entryPreds.push(p);
  }
  if (entryPreds.length !== 1) return null;
  const entryPredIdx = entryPreds[0] as number;

  // Verify pre-loop initialization:
  //   [nodesPtr + 0xc] = 0, [nodesPtr + 0x1c] = nParam
  //   [stackPtr + 0] = 0, [stackPtr + 4] = 0
  //   nodeCountReg = 1, spReg = 1
  //   And entry guards `test nParam, nParam; jne` so nParam >= 1 inside the loop.
  let rootFirstIdx = -1;
  let rootCountIdx = -1;
  let rootStackNodeIdx = -1;
  let rootStackDepthIdx = -1;
  let spInit1 = false;
  let nodeCountReg: string | null = null;
  let nGuardedNonZero = false;

  for (let i = 0; i < loopHeader; i++) {
    const insn = insns[i] as DecodedInsn;
    if (
      insn.opName === "test" &&
      insn.dstReg !== null &&
      insn.srcReg === insn.dstReg &&
      archNormalizeReg(arch, insn.dstReg) === nParamReg
    ) {
      const nxt = insns[i + 1];
      if (nxt !== undefined && nxt.opClass === "jcc" && (nxt.condition === "ne" || nxt.condition === "e")) {
        nGuardedNonZero = true;
      }
    }
    if (insn.opName === "mov" && insn.memAccess.length === 1) {
      const m = insn.memAccess[0]!;
      if (m.kind === "write" && m.base !== null && m.index === null) {
        const b = archNormalizeReg(arch, m.base);
        if (b === nodesPtrReg && m.disp === 0xc && insn.srcReg === null && insn.immediate === 0 && m.width === 4) {
          if (rootFirstIdx >= 0) return null;
          rootFirstIdx = i;
        } else if (b === nodesPtrReg && m.disp === 0x1c && insn.srcReg !== null && archNormalizeReg(arch, insn.srcReg) === nParamReg && m.width === 4) {
          if (rootCountIdx >= 0) return null;
          rootCountIdx = i;
        } else if (b === stackPtrReg && m.disp === 0 && insn.srcReg === null && insn.immediate === 0 && m.width === 4) {
          if (rootStackNodeIdx >= 0) return null;
          rootStackNodeIdx = i;
        } else if (b === stackPtrReg && m.disp === 4 && insn.srcReg === null && insn.immediate === 0 && m.width === 4) {
          if (rootStackDepthIdx >= 0) return null;
          rootStackDepthIdx = i;
        }
      }
    }
    if (insn.opName === "mov" && insn.dstReg !== null && insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate === 1) {
      const r = archNormalizeReg(arch, insn.dstReg);
      if (r === spReg) spInit1 = true;
      else nodeCountReg = r;
    }
  }
  if (
    !nGuardedNonZero ||
    rootFirstIdx < 0 ||
    rootCountIdx < 0 ||
    rootStackNodeIdx < 0 ||
    rootStackDepthIdx < 0 ||
    !dominates(cfg, rootFirstIdx, loopHeader) ||
    !dominates(cfg, rootCountIdx, loopHeader) ||
    !dominates(cfg, rootStackNodeIdx, loopHeader) ||
    !dominates(cfg, rootStackDepthIdx, loopHeader) ||
    !spInit1 ||
    nodeCountReg === null
  ) {
    return null;
  }

  // Verify stack pop sequence right after `dec spReg` at loopHeader + 2:
  //   mov tmp, spReg; shl tmp, 4; lea ptr, [stackPtr + tmp]
  //   mov nodeIdxReg, [ptr]; mov depthReg, [ptr + 4]
  //   mov tmp, nodeIdxReg; shl tmp, 5; lea ptr, [nodesPtr + tmp]
  //   mov firstReg, [ptr + 0xc]; mov countReg, [ptr + 0x1c]
  const popBase = loopHeader + 3;
  if (popBase + 10 >= insns.length) return null;
  const p0 = insns[popBase] as DecodedInsn;     // mov eax, r13d
  const p1 = insns[popBase + 1] as DecodedInsn; // shl rax, 4
  const p2 = insns[popBase + 2] as DecodedInsn; // lea r8, [rcx+rax]
  const p3 = insns[popBase + 3] as DecodedInsn; // mov ebx, [r8]
  const p4 = insns[popBase + 4] as DecodedInsn; // mov ebp, [r8+4]
  const p5 = insns[popBase + 5] as DecodedInsn; // mov eax, ebx
  const p6 = insns[popBase + 6] as DecodedInsn; // shl rax, 5
  const p7 = insns[popBase + 7] as DecodedInsn; // lea r8, [rdx+rax]
  const p8 = insns[popBase + 8] as DecodedInsn; // mov r14d, [r8+0xc]
  const p9 = insns[popBase + 9] as DecodedInsn; // mov r15d, [r8+0x1c]

  if (
    p0.opName !== "mov" || p0.srcReg === null || archNormalizeReg(arch, p0.srcReg) !== spReg || p0.dstReg === null ||
    p1.opName !== "shl" || p1.dstReg === null || archNormalizeReg(arch, p1.dstReg) !== archNormalizeReg(arch, p0.dstReg) || p1.immediate !== 4 ||
    p2.opName !== "lea" || p2.dstReg === null || p2.memAccess.length !== 1 ||
    p2.memAccess[0]!.base === null || archNormalizeReg(arch, p2.memAccess[0]!.base) !== stackPtrReg ||
    p2.memAccess[0]!.index === null || archNormalizeReg(arch, p2.memAccess[0]!.index) !== archNormalizeReg(arch, p0.dstReg) ||
    p2.memAccess[0]!.scale !== 1 || p2.memAccess[0]!.disp !== 0
  ) {
    return null;
  }
  const popPtrReg = archNormalizeReg(arch, p2.dstReg);
  if (
    p3.opName !== "mov" || p3.dstReg === null || p3.memAccess.length !== 1 ||
    p3.memAccess[0]!.base === null || archNormalizeReg(arch, p3.memAccess[0]!.base) !== popPtrReg ||
    p3.memAccess[0]!.disp !== 0 || p3.memAccess[0]!.width !== 4 ||
    p4.opName !== "mov" || p4.dstReg === null || p4.memAccess.length !== 1 ||
    p4.memAccess[0]!.base === null || archNormalizeReg(arch, p4.memAccess[0]!.base) !== popPtrReg ||
    p4.memAccess[0]!.disp !== 4 || p4.memAccess[0]!.width !== 4
  ) {
    return null;
  }
  const nodeIdxReg = archNormalizeReg(arch, p3.dstReg);
  const depthReg = archNormalizeReg(arch, p4.dstReg);

  if (
    p5.opName !== "mov" || p5.srcReg === null || archNormalizeReg(arch, p5.srcReg) !== nodeIdxReg || p5.dstReg === null ||
    p6.opName !== "shl" || p6.dstReg === null || archNormalizeReg(arch, p6.dstReg) !== archNormalizeReg(arch, p5.dstReg) || p6.immediate !== 5 ||
    p7.opName !== "lea" || p7.dstReg === null || p7.memAccess.length !== 1 ||
    p7.memAccess[0]!.base === null || archNormalizeReg(arch, p7.memAccess[0]!.base) !== nodesPtrReg ||
    p7.memAccess[0]!.index === null || archNormalizeReg(arch, p7.memAccess[0]!.index) !== archNormalizeReg(arch, p5.dstReg) ||
    p7.memAccess[0]!.scale !== 1 || p7.memAccess[0]!.disp !== 0
  ) {
    return null;
  }
  const nodePtrReg = archNormalizeReg(arch, p7.dstReg);
  if (
    p8.opName !== "mov" || p8.dstReg === null || p8.memAccess.length !== 1 ||
    p8.memAccess[0]!.base === null || archNormalizeReg(arch, p8.memAccess[0]!.base) !== nodePtrReg ||
    p8.memAccess[0]!.disp !== 0xc || p8.memAccess[0]!.width !== 4 ||
    p9.opName !== "mov" || p9.dstReg === null || p9.memAccess.length !== 1 ||
    p9.memAccess[0]!.base === null || archNormalizeReg(arch, p9.memAccess[0]!.base) !== nodePtrReg ||
    p9.memAccess[0]!.disp !== 0x1c || p9.memAccess[0]!.width !== 4
  ) {
    return null;
  }
  const firstReg = archNormalizeReg(arch, p8.dstReg);
  const countReg = archNormalizeReg(arch, p9.dstReg);

  // Locate the count >= 3 and depth < D guards jumping back to loopHeader.
  const headerOff = (insns[loopHeader] as DecodedInsn).offset;
  let countGuardIdx = -1;
  let depthGuardIdx = -1;
  let maxDepth = -1;
  for (let i = popBase + 10; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    const nxt = insns[i + 1];
    if (nxt === undefined || nxt.opClass !== "jcc" || nxt.branchTarget !== headerOff) continue;
    if (
      insn.opName === "cmp" &&
      insn.dstReg !== null &&
      archNormalizeReg(arch, insn.dstReg) === countReg &&
      insn.immediate !== null &&
      insn.immediate >= 2 &&
      nxt.condition === "be"
    ) {
      countGuardIdx = i;
    }
    if (
      insn.opName === "cmp" &&
      insn.dstReg !== null &&
      archNormalizeReg(arch, insn.dstReg) === depthReg &&
      insn.immediate !== null &&
      insn.immediate >= 1 &&
      insn.immediate <= 62 &&
      nxt.condition === "ae"
    ) {
      depthGuardIdx = i;
      maxDepth = insn.immediate;
    }
  }
  if (countGuardIdx < 0 || depthGuardIdx < 0 || maxDepth < 1) return null;
  // Stack region [0 .. (maxDepth + 1) * 16) must fit inside scratch span (and leave >= 0x400 for bins).
  if ((maxDepth + 2) * 16 > stackFixedSpan) return null;

  // Verify the single push-and-split site:
  //   1. `spReg` is only modified at `loopHeader+2` (`dec`) and once at the push site (`add spReg, 2`).
  //   2. `nodeCountReg` is only modified once inside the loop (`add nodeCountReg, 2`) right next to `add spReg, 2`.
  //   3. Immediately before the push, leftCount (`sub r9d, firstReg; test r9d, r9d; je header`)
  //      and rightCount (`mov r10d, countReg; sub r10d, r9d; test r10d, r10d; je header`)
  //      are checked non-zero, child nodes `[nodeCountReg]` and `[nodeCountReg+1]` get
  //      `(firstReg, r9d)` and `(midReg, r10d)`, `inc depthReg`, and stack slots `[spReg]`
  //      and `[spReg+1]` get `(nodeCountReg+1, depthReg)` and `(nodeCountReg, depthReg)`.
  let spAddIdx = -1;
  let ncAddIdx = -1;
  for (let i = loopHeader; i < insns.length; i++) {
    if (!loopBodySet.has(i)) continue;
    const insn = insns[i] as DecodedInsn;
    for (const w of insn.writesRegs) {
      const wn = archNormalizeReg(arch, w);
      if (wn === spReg && i !== loopHeader + 2) {
        if (insn.opName === "add" && insn.srcReg === null && insn.immediate === 2 && spAddIdx < 0) {
          spAddIdx = i;
        } else {
          return null;
        }
      }
      if (wn === nodeCountReg) {
        if (insn.opName === "add" && insn.srcReg === null && insn.immediate === 2 && ncAddIdx < 0) {
          ncAddIdx = i;
        } else {
          return null;
        }
      }
    }
  }
  if (spAddIdx < 0 || ncAddIdx < 0 || Math.abs(spAddIdx - ncAddIdx) !== 1) return null;

  // Verify the push block sits strictly after depthGuardIdx and has:
  //   - `sub leftCountReg, firstReg; test leftCountReg, leftCountReg; je header`
  //   - `mov rightCountReg, countReg; sub rightCountReg, leftCountReg; test rightCountReg, rightCountReg; je header`
  //   - `inc depthReg` (and depthReg is not modified elsewhere between pop and push)
  let sawLeftNonZero = false;
  let sawRightSubNonZero = false;
  let sawDepthInc = false;
  let depthWritesInLoop = 0;
  let leftCountReg: string | null = null;
  let midReg: string | null = null;
  let rightCountReg: string | null = null;
  let leftCheckIdx = -1;
  let rightCheckIdx = -1;
  for (let i = popBase + 5; i < spAddIdx; i++) {
    const insn = insns[i] as DecodedInsn;
    for (const w of insn.writesRegs) {
      if (archNormalizeReg(arch, w) === depthReg) {
        depthWritesInLoop += 1;
        if (insn.opName === "inc" && i > depthGuardIdx) {
          sawDepthInc = true;
        }
      }
    }
    if (i > depthGuardIdx && insn.opName === "sub" && insn.dstReg !== null && insn.srcReg !== null) {
      const nxt1 = insns[i + 1];
      const nxt2 = insns[i + 2];
      if (
        nxt1 !== undefined && nxt1.opName === "test" && nxt1.dstReg !== null && nxt1.srcReg === nxt1.dstReg &&
        archNormalizeReg(arch, nxt1.dstReg) === archNormalizeReg(arch, insn.dstReg) &&
        nxt2 !== undefined && nxt2.opClass === "jcc" && nxt2.condition === "e" && nxt2.branchTarget === headerOff
      ) {
        if (archNormalizeReg(arch, insn.srcReg) === firstReg) {
          sawLeftNonZero = true;
          leftCheckIdx = i;
          leftCountReg = archNormalizeReg(arch, insn.dstReg);
          // Immediately before `sub leftCountReg, firstReg` should be `mov leftCountReg, midReg`.
          const prev = insns[i - 1];
          if (
            prev !== undefined &&
            prev.opName === "mov" &&
            prev.dstReg !== null &&
            prev.srcReg !== null &&
            prev.memAccess.length === 0 &&
            archNormalizeReg(arch, prev.dstReg) === leftCountReg
          ) {
            midReg = archNormalizeReg(arch, prev.srcReg);
          }
        } else if (sawLeftNonZero && leftCountReg !== null && archNormalizeReg(arch, insn.srcReg) === leftCountReg) {
          const prev = insns[i - 1];
          if (
            prev !== undefined &&
            prev.opName === "mov" &&
            prev.dstReg !== null &&
            prev.srcReg !== null &&
            prev.memAccess.length === 0 &&
            archNormalizeReg(arch, prev.dstReg) === archNormalizeReg(arch, insn.dstReg) &&
            archNormalizeReg(arch, prev.srcReg) === countReg
          ) {
            sawRightSubNonZero = true;
            rightCheckIdx = i;
            rightCountReg = archNormalizeReg(arch, insn.dstReg);
          }
        }
      }
    }
  }
  if (
    !sawLeftNonZero ||
    !sawRightSubNonZero ||
    !sawDepthInc ||
    depthWritesInLoop !== 1 ||
    leftCountReg === null ||
    midReg === null ||
    rightCountReg === null ||
    leftCheckIdx < 0 ||
    rightCheckIdx <= leftCheckIdx ||
    rightCheckIdx + 2 >= spAddIdx - 13 ||
    !dominates(cfg, countGuardIdx, depthGuardIdx) ||
    !dominates(cfg, depthGuardIdx, leftCheckIdx) ||
    !dominates(cfg, leftCheckIdx, rightCheckIdx) ||
    !dominates(cfg, rightCheckIdx, spAddIdx)
  ) {
    return null;
  }

  // Structural def-use check: verify NONE of `leftCountReg`, `midReg`, or `rightCountReg` is
  // overwritten between its non-zero check and the child-node stores `c3..c6`, and verify
  // straight-line flow from `rightCheckIdx + 2` through the child/push stores so nothing can
  // branch around the non-zero checks into the child/push sequence!
  for (let k = leftCheckIdx + 1; k <= spAddIdx - 10; k++) {
    const insn = insns[k] as DecodedInsn;
    for (const w of insn.writesRegs) {
      const wn = archNormalizeReg(arch, w);
      if (wn === leftCountReg || wn === midReg) {
        return null;
      }
      if (k > rightCheckIdx && wn === rightCountReg) {
        return null;
      }
    }
  }
  for (let k = rightCheckIdx + 3; k <= spAddIdx - 16; k++) {
    const preds = cfg.pred[k] as number[];
    if (preds.length !== 1 || preds[0] !== k - 1) return null;
  }

  // Verify the exact straight-line child-node initialization and worklist push sequence ending at `spAddIdx`:
  //   c0..c6 (spAddIdx-16 .. spAddIdx-10):
  //     mov tmp, nodeCountReg; shl tmp, 5; lea childPtr, [nodesPtr + tmp]
  //     mov [childPtr+0x0c], firstReg; mov [childPtr+0x1c], leftCountReg
  //     mov [childPtr+0x2c], midReg;   mov [childPtr+0x3c], rightCountReg
  //   q0..q8 (spAddIdx-9 .. spAddIdx-1):
  //     inc depthReg
  //     mov tmp, spReg; shl tmp, 4; lea pushPtr, [stackPtr + tmp]
  //     lea child1Reg, [nodeCountReg + 1]
  //     mov [pushPtr+0x00], child1Reg; mov [pushPtr+0x04], depthReg
  //     mov [pushPtr+0x10], nodeCountReg; mov [pushPtr+0x14], depthReg
  if (spAddIdx < popBase + 16) return null;
  // Require single-entry straight-line flow across `[spAddIdx - 16 .. max(spAddIdx, ncAddIdx) + 1]`.
  const pushSeqStart = spAddIdx - 16;
  const pushSeqEnd = Math.max(spAddIdx, ncAddIdx) + 1;
  for (let k = pushSeqStart + 1; k <= pushSeqEnd; k++) {
    const preds = cfg.pred[k] as number[];
    if (preds.length !== 1 || preds[0] !== k - 1) return null;
  }

  const c0 = insns[spAddIdx - 16] as DecodedInsn;
  const c1 = insns[spAddIdx - 15] as DecodedInsn;
  const c2 = insns[spAddIdx - 14] as DecodedInsn;
  const c3 = insns[spAddIdx - 13] as DecodedInsn;
  const c4 = insns[spAddIdx - 12] as DecodedInsn;
  const c5 = insns[spAddIdx - 11] as DecodedInsn;
  const c6 = insns[spAddIdx - 10] as DecodedInsn;
  if (
    c0.opName !== "mov" || c0.dstReg === null || c0.srcReg === null || c0.memAccess.length !== 0 ||
    archNormalizeReg(arch, c0.srcReg) !== nodeCountReg ||
    c1.opName !== "shl" || c1.dstReg === null || archNormalizeReg(arch, c1.dstReg) !== archNormalizeReg(arch, c0.dstReg) || c1.immediate !== 5 ||
    c2.opName !== "lea" || c2.dstReg === null || c2.memAccess.length !== 1 ||
    c2.memAccess[0]!.base === null || archNormalizeReg(arch, c2.memAccess[0]!.base) !== nodesPtrReg ||
    c2.memAccess[0]!.index === null || archNormalizeReg(arch, c2.memAccess[0]!.index) !== archNormalizeReg(arch, c0.dstReg) ||
    c2.memAccess[0]!.scale !== 1 || c2.memAccess[0]!.disp !== 0
  ) {
    return null;
  }
  const childPtrReg = archNormalizeReg(arch, c2.dstReg);
  const checkChildStore = (ins: DecodedInsn, disp: number, srcExpected: string): boolean =>
    ins.opName === "mov" &&
    ins.srcReg !== null &&
    archNormalizeReg(arch, ins.srcReg) === srcExpected &&
    ins.memAccess.length === 1 &&
    ins.memAccess[0]!.kind === "write" &&
    ins.memAccess[0]!.base !== null &&
    archNormalizeReg(arch, ins.memAccess[0]!.base) === childPtrReg &&
    ins.memAccess[0]!.index === null &&
    ins.memAccess[0]!.disp === disp &&
    ins.memAccess[0]!.width === 4;
  if (
    !checkChildStore(c3, 0x0c, firstReg) ||
    !checkChildStore(c4, 0x1c, leftCountReg) ||
    !checkChildStore(c5, 0x2c, midReg) ||
    !checkChildStore(c6, 0x3c, rightCountReg)
  ) {
    return null;
  }

  const q0 = insns[spAddIdx - 9] as DecodedInsn;
  const q1 = insns[spAddIdx - 8] as DecodedInsn;
  const q2 = insns[spAddIdx - 7] as DecodedInsn;
  const q3 = insns[spAddIdx - 6] as DecodedInsn;
  const q4 = insns[spAddIdx - 5] as DecodedInsn;
  const q5 = insns[spAddIdx - 4] as DecodedInsn;
  const q6 = insns[spAddIdx - 3] as DecodedInsn;
  const q7 = insns[spAddIdx - 2] as DecodedInsn;
  const q8 = insns[spAddIdx - 1] as DecodedInsn;
  if (
    q0.opName !== "inc" || q0.dstReg === null || archNormalizeReg(arch, q0.dstReg) !== depthReg ||
    q1.opName !== "mov" || q1.dstReg === null || q1.srcReg === null || q1.memAccess.length !== 0 ||
    archNormalizeReg(arch, q1.srcReg) !== spReg ||
    q2.opName !== "shl" || q2.dstReg === null || archNormalizeReg(arch, q2.dstReg) !== archNormalizeReg(arch, q1.dstReg) || q2.immediate !== 4 ||
    q3.opName !== "lea" || q3.dstReg === null || q3.memAccess.length !== 1 ||
    q3.memAccess[0]!.base === null || archNormalizeReg(arch, q3.memAccess[0]!.base) !== stackPtrReg ||
    q3.memAccess[0]!.index === null || archNormalizeReg(arch, q3.memAccess[0]!.index) !== archNormalizeReg(arch, q1.dstReg) ||
    q3.memAccess[0]!.scale !== 1 || q3.memAccess[0]!.disp !== 0
  ) {
    return null;
  }
  const pushPtrReg = archNormalizeReg(arch, q3.dstReg);
  if (
    q4.opName !== "lea" || q4.dstReg === null || q4.memAccess.length !== 1 ||
    q4.memAccess[0]!.base === null || archNormalizeReg(arch, q4.memAccess[0]!.base) !== nodeCountReg ||
    q4.memAccess[0]!.index !== null || q4.memAccess[0]!.disp !== 1
  ) {
    return null;
  }
  const child1Reg = archNormalizeReg(arch, q4.dstReg);
  if (child1Reg === pushPtrReg || child1Reg === depthReg || child1Reg === nodeCountReg) return null;
  const checkPushStore = (ins: DecodedInsn, disp: number, srcExpected: string): boolean =>
    ins.opName === "mov" &&
    ins.srcReg !== null &&
    archNormalizeReg(arch, ins.srcReg) === srcExpected &&
    ins.memAccess.length === 1 &&
    ins.memAccess[0]!.kind === "write" &&
    ins.memAccess[0]!.base !== null &&
    archNormalizeReg(arch, ins.memAccess[0]!.base) === pushPtrReg &&
    ins.memAccess[0]!.index === null &&
    ins.memAccess[0]!.disp === disp &&
    ins.memAccess[0]!.width === 4;
  if (
    !checkPushStore(q5, 0x00, child1Reg) ||
    !checkPushStore(q6, 0x04, depthReg) ||
    !checkPushStore(q7, 0x10, nodeCountReg) ||
    !checkPushStore(q8, 0x14, depthReg)
  ) {
    return null;
  }

  // Memory write isolation for `[stackPtr + 0 .. 0x3ff]` and node `first`/`count` fields is
  // enforced directly against the unified converged `CatState` (including `stackSlots` pointer
  // provenance) in `src/catalog/verify.ts` using `childStoreStart..childStoreEnd` and
  // `pushStoreStart..pushStoreEnd`.

  // Verify the exact 4-instruction AABB + first/count restore sequence on `nodePtrReg` between
  // `popBase + 10` and `countGuardIdx` (with `nodePtrReg` unmodified from `popBase + 7` to `aabbStoreEnd`).
  let aabbStoreStart = -1;
  for (let i = popBase + 10; i + 3 < countGuardIdx; i++) {
    const a0 = insns[i] as DecodedInsn;
    const a1 = insns[i + 1] as DecodedInsn;
    const a2 = insns[i + 2] as DecodedInsn;
    const a3 = insns[i + 3] as DecodedInsn;
    if (
      a0.opClass === "sse_mov" && a0.memAccess.length === 1 &&
      a0.memAccess[0]!.kind === "write" && a0.memAccess[0]!.base !== null &&
      archNormalizeReg(arch, a0.memAccess[0]!.base) === nodePtrReg && a0.memAccess[0]!.index === null &&
      a0.memAccess[0]!.disp === 0 && a0.memAccess[0]!.width === 16 &&
      a1.opClass === "sse_mov" && a1.memAccess.length === 1 &&
      a1.memAccess[0]!.kind === "write" && a1.memAccess[0]!.base !== null &&
      archNormalizeReg(arch, a1.memAccess[0]!.base) === nodePtrReg && a1.memAccess[0]!.index === null &&
      a1.memAccess[0]!.disp === 0x10 && a1.memAccess[0]!.width === 16 &&
      a2.opName === "mov" && a2.srcReg !== null && archNormalizeReg(arch, a2.srcReg) === firstReg &&
      a2.memAccess.length === 1 && a2.memAccess[0]!.kind === "write" && a2.memAccess[0]!.base !== null &&
      archNormalizeReg(arch, a2.memAccess[0]!.base) === nodePtrReg && a2.memAccess[0]!.index === null &&
      a2.memAccess[0]!.disp === 0x0c && a2.memAccess[0]!.width === 4 &&
      a3.opName === "mov" && a3.srcReg !== null && archNormalizeReg(arch, a3.srcReg) === countReg &&
      a3.memAccess.length === 1 && a3.memAccess[0]!.kind === "write" && a3.memAccess[0]!.base !== null &&
      archNormalizeReg(arch, a3.memAccess[0]!.base) === nodePtrReg && a3.memAccess[0]!.index === null &&
      a3.memAccess[0]!.disp === 0x1c && a3.memAccess[0]!.width === 4
    ) {
      aabbStoreStart = i;
      break;
    }
  }
  if (aabbStoreStart < 0) return null;
  const aabbStoreEnd = aabbStoreStart + 3;
  // Require straight-line flow across `aabbStoreStart..aabbStoreEnd` and `nodePtrReg` unmodified since `popBase + 7`.
  for (let k = aabbStoreStart + 1; k <= aabbStoreEnd; k++) {
    const preds = cfg.pred[k] as number[];
    if (preds.length !== 1 || preds[0] !== k - 1) return null;
  }
  for (let k = popBase + 8; k <= aabbStoreEnd; k++) {
    const insn = insns[k] as DecodedInsn;
    for (const w of insn.writesRegs) {
      if (archNormalizeReg(arch, w) === nodePtrReg) return null;
    }
  }

  // Verify the exact 5-instruction parent leaf-to-internal conversion right before `c0`
  // (`spAddIdx - 21 .. spAddIdx - 17`):
  //   mov tmp, nodeIdxReg; shl tmp, 5; lea parentPtr, [nodesPtr + tmp]
  //   mov [parentPtr + 0x0c], nodeCountReg; mov [parentPtr + 0x1c], 0
  if (spAddIdx < popBase + 21) return null;
  const pm0 = insns[spAddIdx - 21] as DecodedInsn;
  const pm1 = insns[spAddIdx - 20] as DecodedInsn;
  const pm2 = insns[spAddIdx - 19] as DecodedInsn;
  const parentLeftIdx = spAddIdx - 18;
  const parentCountZeroIdx = spAddIdx - 17;
  const pm3 = insns[parentLeftIdx] as DecodedInsn;
  const pm4 = insns[parentCountZeroIdx] as DecodedInsn;
  if (
    pm0.opName !== "mov" || pm0.dstReg === null || pm0.srcReg === null || pm0.memAccess.length !== 0 ||
    archNormalizeReg(arch, pm0.srcReg) !== nodeIdxReg ||
    pm1.opName !== "shl" || pm1.dstReg === null || archNormalizeReg(arch, pm1.dstReg) !== archNormalizeReg(arch, pm0.dstReg) || pm1.immediate !== 5 ||
    pm2.opName !== "lea" || pm2.dstReg === null || pm2.memAccess.length !== 1 ||
    pm2.memAccess[0]!.base === null || archNormalizeReg(arch, pm2.memAccess[0]!.base) !== nodesPtrReg ||
    pm2.memAccess[0]!.index === null || archNormalizeReg(arch, pm2.memAccess[0]!.index) !== archNormalizeReg(arch, pm0.dstReg) ||
    pm2.memAccess[0]!.scale !== 1 || pm2.memAccess[0]!.disp !== 0
  ) {
    return null;
  }
  const parentPtrReg = archNormalizeReg(arch, pm2.dstReg);
  if (
    pm3.opName !== "mov" || pm3.srcReg === null || archNormalizeReg(arch, pm3.srcReg) !== nodeCountReg ||
    pm3.memAccess.length !== 1 || pm3.memAccess[0]!.kind !== "write" || pm3.memAccess[0]!.base === null ||
    archNormalizeReg(arch, pm3.memAccess[0]!.base) !== parentPtrReg || pm3.memAccess[0]!.index !== null ||
    pm3.memAccess[0]!.disp !== 0x0c || pm3.memAccess[0]!.width !== 4 ||
    pm4.opName !== "mov" || pm4.srcReg !== null || pm4.immediate !== 0 ||
    pm4.memAccess.length !== 1 || pm4.memAccess[0]!.kind !== "write" || pm4.memAccess[0]!.base === null ||
    archNormalizeReg(arch, pm4.memAccess[0]!.base) !== parentPtrReg || pm4.memAccess[0]!.index !== null ||
    pm4.memAccess[0]!.disp !== 0x1c || pm4.memAccess[0]!.width !== 4
  ) {
    return null;
  }
  for (let k = spAddIdx - 20; k <= spAddIdx - 16; k++) {
    const preds = cfg.pred[k] as number[];
    if (preds.length !== 1 || preds[0] !== k - 1) return null;
  }

  // Verify the jump right after `spAddIdx`/`ncAddIdx` returns to `loopHeader`.
  const jumpIdx = Math.max(spAddIdx, ncAddIdx) + 1;
  const jumpInsn = insns[jumpIdx];
  if (jumpInsn === undefined || jumpInsn.opClass !== "jmp" || jumpInsn.branchTarget !== headerOff) {
    return null;
  }

  // Global write ban on `stackPtrReg` and `nodesPtrReg` across the ENTIRE routine,
  // on `nParamReg` before `rootCountIdx` (when `[nodesPtr+0x1c] = nParamReg` runs),
  // and on `firstReg`/`countReg`/`nodeIdxReg` inside the loop.
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    for (const w of insn.writesRegs) {
      const wn = archNormalizeReg(arch, w);
      if (wn === stackPtrReg || wn === nodesPtrReg) {
        return null;
      }
      if (wn === nParamReg && i <= rootCountIdx) {
        return null;
      }
    }
  }
  for (let i = popBase + 10; i <= jumpIdx; i++) {
    const insn = insns[i] as DecodedInsn;
    for (const w of insn.writesRegs) {
      const wn = archNormalizeReg(arch, w);
      if (wn === firstReg || wn === countReg || wn === nodeIdxReg) {
        return null;
      }
    }
  }

  return {
    loopHeader,
    stackPtrReg,
    stackStride: 16,
    maxDepth,
    spReg,
    nodesPtrReg,
    nodeStride: 32,
    nodeCountReg,
    nParamReg,
    popNodeLoadIdx: popBase + 3,
    popDepthLoadIdx: popBase + 4,
    nodeFirstLoadIdx: popBase + 8,
    nodeCountLoadIdx: popBase + 9,
    nodeIdxReg,
    depthReg,
    firstReg,
    countReg,
    depthGuardIdx,
    countGuardIdx,
    maxSpHeader: maxDepth + 1,
    maxSpPush: maxDepth - 1,
    entryPredIdx,
    rootFirstIdx,
    rootCountIdx,
    rootStackNodeIdx,
    rootStackDepthIdx,
    aabbStoreStart,
    aabbStoreEnd,
    parentLeftIdx,
    parentCountZeroIdx,
    childStoreStart: spAddIdx - 13,
    childStoreEnd: spAddIdx - 10,
    pushStoreStart: spAddIdx - 4,
    pushStoreEnd: spAddIdx - 1,
  };
}
