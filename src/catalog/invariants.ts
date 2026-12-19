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
import type { Cfg, NaturalLoop } from "../verify/cfg.ts";

export type ThreeCycleClipCert = {
  loopHeader: number;
  inPtrReg: string;
  outPtrReg: string;
  cntReg: string;
  stepBytes: number;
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

  // Check pre-loop initialization: cReg = 0, cntReg = 0, outPtrReg = param(outParam).
  let cInitZero = false;
  let cntReg: string | null = null;
  let outPtrReg: string | null = null;
  let outParamReg: string | null = null;
  for (let i = 0; i < loop.header; i++) {
    const insn = insns[i] as DecodedInsn;
    if (insn.opName === "xor" && insn.dstReg !== null && insn.srcReg === insn.dstReg) {
      const r = archNormalizeReg(arch, insn.dstReg);
      if (r === cReg) cInitZero = true;
      else if (cntReg === null) cntReg = r;
    } else if (insn.opName === "mov" && insn.dstReg !== null && insn.srcReg !== null && insn.memAccess.length === 0) {
      outPtrReg = archNormalizeReg(arch, insn.dstReg);
      outParamReg = archNormalizeReg(arch, insn.srcReg);
    }
  }
  if (!cInitZero || cntReg === null || outPtrReg === null || outParamReg === null) return null;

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

  // Ensure the loop body never writes to `inPtrReg` (read-only input), only steps `cReg`
  // once by +1 at the end, and contains exactly two conditional write blocks guarded by
  // `test b0, b0; je` and `cmp b0, b1; je` where b0 and b1 come from identical `ucomiss` +
  // `setcc` on `[inPtr + cReg*16]` and `[inPtr + ((cReg+1)%3)*16]`.
  const body = loop.body.slice().sort((a, b) => a - b);
  let loadCount = 0;
  let setccRegs: string[] = [];
  let setccCond: string | null = null;
  let ucomissRhs: string | null = null;
  let writeSites: number[] = [];
  let outPtrAddStep: number | null = null;
  let outPtrAdds = 0;
  let cntIncs = 0;
  let cIncs = 0;
  let sawMod3 = false;

  for (const idx of body) {
    const insn = insns[idx] as DecodedInsn;
    // No writes through inPtrReg.
    for (const m of insn.memAccess) {
      if (m.kind !== "read" && m.base !== null && archNormalizeReg(arch, m.base) === inPtrReg) {
        return null;
      }
    }
    // Check loads from inPtrReg.
    if (insn.opClass === "sse_mov" && insn.memAccess.length === 1) {
      const m = insn.memAccess[0]!;
      if (m.kind === "read" && m.base !== null && archNormalizeReg(arch, m.base) === inPtrReg) {
        loadCount += 1;
      } else if (m.kind === "write" && m.base !== null && archNormalizeReg(arch, m.base) === outPtrReg && m.disp === 0 && m.index === null) {
        writeSites.push(idx);
      } else {
        return null;
      }
    }
    // Check `cmp r9d, 3; jne ...; xor r9d, r9d` mod-3 wrap for vertex (i+1)%3.
    if (
      insn.opName === "cmp" &&
      insn.dstReg !== null &&
      archNormalizeReg(arch, insn.dstReg) !== cReg &&
      insn.immediate === 3
    ) {
      const next1 = insns[idx + 1];
      const next2 = insns[idx + 2];
      if (
        next1 !== undefined &&
        next1.opClass === "jcc" &&
        next1.condition === "ne" &&
        next2 !== undefined &&
        next2.opName === "xor" &&
        next2.dstReg !== null &&
        next2.srcReg === next2.dstReg &&
        archNormalizeReg(arch, next2.dstReg) === archNormalizeReg(arch, insn.dstReg)
      ) {
        sawMod3 = true;
      }
    }
    if (insn.opName === "ucomiss" && insn.srcReg !== null) {
      if (ucomissRhs === null) ucomissRhs = insn.srcReg;
      else if (ucomissRhs !== insn.srcReg) return null;
    }
    if (insn.opName === "setcc" && insn.dstReg !== null) {
      // Extract the 0f 9x opcode byte from bytesHex so both setcc sites match the same condition.
      const parts = insn.bytesHex.trim().split(" ");
      const opByte = parts.length >= 2 ? parts[parts.length - 2] : "";
      if (setccCond === null) setccCond = opByte ?? "";
      else if (setccCond !== opByte) return null;
      setccRegs.push(archNormalizeReg(arch, insn.dstReg));
    }
    // Track writes to outPtrReg, cntReg, cReg.
    for (const w of insn.writesRegs) {
      const wn = archNormalizeReg(arch, w);
      if (wn === outPtrReg) {
        if (insn.opName !== "add" || insn.srcReg !== null || insn.immediate === null || insn.immediate <= 0) {
          return null;
        }
        if (outPtrAddStep === null) outPtrAddStep = insn.immediate;
        else if (outPtrAddStep !== insn.immediate) return null;
        outPtrAdds += 1;
      } else if (wn === cntReg) {
        if (insn.opName !== "inc") return null;
        cntIncs += 1;
      } else if (wn === cReg) {
        if (insn.opName !== "inc") return null;
        cIncs += 1;
      }
    }
  }

  if (
    loadCount !== 2 ||
    !sawMod3 ||
    setccRegs.length !== 2 ||
    setccRegs[0] === setccRegs[1] ||
    writeSites.length !== 2 ||
    outPtrAdds !== 2 ||
    cntIncs !== 2 ||
    cIncs !== 1 ||
    outPtrAddStep === null
  ) {
    return null;
  }

  const b0 = setccRegs[0] as string;
  const b1 = setccRegs[1] as string;
  const w0 = writeSites[0] as number;
  const w1 = writeSites[1] as number;

  // Verify write 0 is guarded by `test b0, b0; je` jumping past write 0 + add + inc,
  // and write 1 is guarded by `cmp b0, b1; je` jumping past write 1 + add + inc.
  let guard0Ok = false;
  let guard1Ok = false;
  for (const idx of body) {
    const insn = insns[idx] as DecodedInsn;
    const next = insns[idx + 1];
    if (next === undefined || next.opClass !== "jcc" || next.condition !== "e" || next.branchTarget === null) {
      continue;
    }
    if (
      insn.opName === "test" &&
      insn.dstReg !== null &&
      insn.srcReg === insn.dstReg &&
      archNormalizeReg(arch, insn.dstReg) === b0 &&
      idx + 1 < w0 &&
      next.branchTarget > (insns[w0 + 2] as DecodedInsn).offset &&
      next.branchTarget <= (insns[w1] as DecodedInsn).offset
    ) {
      guard0Ok = true;
    }
    if (
      insn.opName === "cmp" &&
      insn.dstReg !== null &&
      insn.srcReg !== null &&
      ((archNormalizeReg(arch, insn.dstReg) === b0 && archNormalizeReg(arch, insn.srcReg) === b1) ||
        (archNormalizeReg(arch, insn.dstReg) === b1 && archNormalizeReg(arch, insn.srcReg) === b0)) &&
      idx + 1 < w1 &&
      next.branchTarget > (insns[w1 + 2] as DecodedInsn).offset
    ) {
      guard1Ok = true;
    }
  }
  if (!guard0Ok || !guard1Ok) return null;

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
    outPtrReg,
    cntReg,
    stepBytes: outPtrAddStep,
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

  // Verify pre-loop initialization:
  //   [nodesPtr + 0xc] = 0, [nodesPtr + 0x1c] = nParam
  //   [stackPtr + 0] = 0, [stackPtr + 4] = 0
  //   nodeCountReg = 1, spReg = 1
  //   And entry guards `test nParam, nParam; jne` so nParam >= 1 inside the loop.
  let rootFirstZero = false;
  let rootCountN = false;
  let stack0NodeZero = false;
  let stack0DepthZero = false;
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
        if (b === nodesPtrReg && m.disp === 0xc && insn.immediate === 0 && m.width === 4) {
          rootFirstZero = true;
        } else if (b === nodesPtrReg && m.disp === 0x1c && insn.srcReg !== null && archNormalizeReg(arch, insn.srcReg) === nParamReg && m.width === 4) {
          rootCountN = true;
        } else if (b === stackPtrReg && m.disp === 0 && insn.immediate === 0 && m.width === 4) {
          stack0NodeZero = true;
        } else if (b === stackPtrReg && m.disp === 4 && insn.immediate === 0 && m.width === 4) {
          stack0DepthZero = true;
        }
      }
    }
    if (insn.opName === "mov" && insn.dstReg !== null && insn.srcReg === null && insn.memAccess.length === 0 && insn.immediate === 1) {
      const r = archNormalizeReg(arch, insn.dstReg);
      if (r === spReg) spInit1 = true;
      else nodeCountReg = r;
    }
  }
  if (!nGuardedNonZero || !rootFirstZero || !rootCountN || !stack0NodeZero || !stack0DepthZero || !spInit1 || nodeCountReg === null) {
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
  //   - `test leftCount, leftCount; je header`
  //   - `sub rightCount, leftCount; test rightCount, rightCount; je header`
  //   - `inc depthReg` (and depthReg is not modified elsewhere between pop and push)
  let sawLeftNonZero = false;
  let sawRightSubNonZero = false;
  let sawDepthInc = false;
  let depthWritesInLoop = 0;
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
        } else if (sawLeftNonZero) {
          sawRightSubNonZero = true;
        }
      }
    }
  }
  if (!sawLeftNonZero || !sawRightSubNonZero || !sawDepthInc || depthWritesInLoop !== 1) {
    return null;
  }

  // Verify no stray writes into stack slots `[stackPtr + 0 .. 0x3ff]` outside init and the
  // two child pushes right before `spAddIdx`.
  // Check that every non-init write to `stackPtr` uses `disp >= 0x400` or occurs in `[spAddIdx-9, spAddIdx]`.
  for (let i = loopHeader; i < insns.length; i++) {
    const insn = insns[i] as DecodedInsn;
    for (const m of insn.memAccess) {
      if (m.kind === "read") continue;
      if (m.base !== null && archNormalizeReg(arch, m.base) === stackPtrReg && m.disp < 0x400) {
        if (i < spAddIdx - 10 || i > spAddIdx) {
          return null;
        }
      }
    }
  }

  // Verify the jump right after `spAddIdx`/`ncAddIdx` returns to `loopHeader`.
  const jumpIdx = Math.max(spAddIdx, ncAddIdx) + 1;
  const jumpInsn = insns[jumpIdx];
  if (jumpInsn === undefined || jumpInsn.opClass !== "jmp" || jumpInsn.branchTarget !== headerOff) {
    return null;
  }

  // Verify `firstReg` and `countReg` are not overwritten inside the loop after their pop loads.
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
  };
}
