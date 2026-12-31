/**
 * Static `clone` / `spawn_worker` verified-entry & stack-bounds verifier (`P3.2` / `FB2-04`).
 *
 * Enforces fail-closed worker launch invariants on raw x86-64 and AArch64 machine code:
 *   1. Identifies every direct `call`/`bl` or tail `jmp`/`b` targeting any `spawn_worker` VA.
 *   2. Treats EVERY branch/call target inside the routine as a basic-block boundary so an
 *      internal jump cannot bypass worker-pointer or stack-size setup and land on `call spawn_worker`.
 *   3. Statically resolves the worker entry VA (`rdi` on x86-64 via RIP-relative `lea` or exact
 *      constant/copy; `x0` on AArch64 via `adr` or `adrp`+`add` or exact constant/copy) and
 *      `stack_bytes` (`rdx` on x86-64; `x2` on AArch64).
 *   4. Refuses dynamic/unresolved worker pointers, data-section addresses, interior non-entry
 *      instruction offsets, or out-of-range/unaligned `stack_bytes` (`[4096, 1048576]`, 16-byte aligned).
 *   5. Composes with `evaluateSyscallSites` (`syscall-contracts.ts`) and preserves the honest
 *      `native_threads_unmodeled` premise unless `concurrentMemoryModelVerified === true`.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { decodeArm64Leaf } from "./decode-arm64.ts";
import { decodeLeaf, type DecodedInsn } from "./decode-x64.ts";
import { evaluateSyscallSites, type SyscallSiteCheck } from "./syscall-contracts.ts";

export const SPAWN_WORKER_MIN_STACK_BYTES = 4096;
export const SPAWN_WORKER_MAX_STACK_BYTES = 1_048_576;
export const SPAWN_WORKER_STACK_ALIGN = 16;

export type NativeThreadArch = "linux-x86_64" | "linux-aarch64";

export type NativeCloneSpanRange = {
  readonly startVa: number;
  readonly endVa: number;
};

export type NativeCloneVerifyRequest = {
  readonly arch: NativeThreadArch;
  readonly bytes: readonly number[];
  readonly codeBaseVa: number;
  readonly spawnWorkerEntryVas: readonly number[];
  readonly verifiedWorkerEntryVas: readonly number[];
  /** Optional full VA ranges of every `spawn_worker` span so interior branch targets fail closed. */
  readonly spawnWorkerRanges?: readonly NativeCloneSpanRange[];
  /** Optional span-relative offsets targeted by external branches/calls from other spans. */
  readonly externalEntryOffsets?: readonly number[];
  /**
   * When true (required for `ET_DYN` static PIE images relocated by ASLR), worker entry VAs must
   * be derived PC-relatively (`lea [rip+disp]` on x86-64; `adr`/`adrp+add` on AArch64) and not
   * from hardcoded link-time constant immediates (`mov edi, imm` / `movz`).
   */
  readonly requirePcRelativeWorkerVa?: boolean;
  readonly concurrentMemoryModelVerified?: boolean;
};

export type VerifiedWorkerCallSite = {
  readonly callOffset: number;
  readonly callVa: number;
  readonly targetVa: number;
  readonly workerEntryVa: number;
  readonly stackBytes: number;
};

export type NativeCloneVerifyResult =
  | {
      readonly ok: true;
      readonly callSites: readonly VerifiedWorkerCallSite[];
      readonly premises: readonly string[];
    }
  | {
      readonly ok: false;
      readonly code:
        | "clone-invalid-input"
        | "clone-decode-failed"
        | "clone-unproved-worker-entry"
        | "clone-unverified-worker-entry"
        | "clone-non-pie-worker-entry"
        | "clone-invalid-stack-bytes"
        | "clone-indirect-transfer-forbidden"
        | "clone-non-call-transfer-forbidden"
        | "clone-interior-spawn-target"
        | "clone-misaligned-external-entry"
        | "clone-syscall-contract-failed";
      readonly offset: number;
      readonly message: string;
      readonly premises: readonly string[];
    };

function normX64Reg(reg: string | null): string | null {
  if (reg === null) return null;
  const r = reg.toLowerCase();
  if (r === "eax" || r === "ax" || r === "al" || r === "ah") return "rax";
  if (r === "ebx" || r === "bx" || r === "bl" || r === "bh") return "rbx";
  if (r === "ecx" || r === "cx" || r === "cl" || r === "ch") return "rcx";
  if (r === "edx" || r === "dx" || r === "dl" || r === "dh") return "rdx";
  if (r === "esi" || r === "si" || r === "sil") return "rsi";
  if (r === "edi" || r === "di" || r === "dil") return "rdi";
  if (r === "ebp" || r === "bp" || r === "bpl") return "rbp";
  if (r === "esp" || r === "sp" || r === "spl") return "rsp";
  const m = /^r(8|9|10|11|12|13|14|15)[dwb]?$/.exec(r);
  if (m !== null) return `r${m[1]!}`;
  return r;
}

function normArm64Reg(reg: string | null): string | null {
  if (reg === null) return null;
  const r = reg.toLowerCase();
  if (r === "wzr" || r === "xzr") return "xzr";
  if (r === "wsp" || r === "sp") return "sp";
  const m = /^[xw](\d+)$/.exec(r);
  if (m !== null) return `x${m[1]!}`;
  return r;
}

function parseArm64WordFromHex(bytesHex: string): number | null {
  const compact = bytesHex.replace(/\s+/g, "");
  if (compact.length !== 8 || !/^[0-9a-fA-F]{8}$/.test(compact)) return null;
  const b0 = Number.parseInt(compact.slice(0, 2), 16);
  const b1 = Number.parseInt(compact.slice(2, 4), 16);
  const b2 = Number.parseInt(compact.slice(4, 6), 16);
  const b3 = Number.parseInt(compact.slice(6, 8), 16);
  return (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
}

function updateArm64WideMove(cur: bigint | undefined, word: number): bigint | null {
  const sf = (word >>> 31) & 1;
  const opc = (word >>> 29) & 3;
  const hw = (word >>> 21) & 3;
  if (sf === 0 && hw >= 2) return null;
  const shift = BigInt(hw * 16);
  const imm16 = BigInt((word >>> 5) & 0xffff);
  const maskWidth = sf === 1 ? 0xffffffffffffffffn : 0xffffffffn;
  if (opc === 2) return (imm16 << shift) & maskWidth;
  if (opc === 0) return (~(imm16 << shift)) & maskWidth;
  if (opc === 3) {
    if (cur === undefined) return null;
    const clearMask = ~(0xffffn << shift);
    return ((cur & clearMask) | (imm16 << shift)) & maskWidth;
  }
  return null;
}

function bigintToSafeNonNeg(v: bigint | undefined): number | null {
  if (v === undefined || v < 0n || v > BigInt(Number.MAX_SAFE_INTEGER)) return null;
  return Number(v);
}

function collectBlockBoundaryOffsets(insns: readonly DecodedInsn[]): Set<number> {
  const boundaries = new Set<number>([0]);
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (
      (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call") &&
      insn.branchTarget !== null
    ) {
      boundaries.add(insn.branchTarget);
    }
    if (insn.branchKind === "jcc" || insn.branchKind === "jmp" || insn.opClass === "ret") {
      boundaries.add(insn.offset + insn.length);
    }
  }
  return boundaries;
}

type TrackedRegVal = {
  readonly val: bigint;
  readonly pcRelative: boolean;
};

function stepX64Regs(insn: DecodedInsn, codeBaseVa: number, regs: Map<string, TrackedRegVal>): void {
  const dst = normX64Reg(insn.dstReg);
  const clearWritten = (): void => {
    for (let i = 0; i < insn.writesRegs.length; i++) {
      const r = normX64Reg(insn.writesRegs[i]!);
      if (r !== null) regs.delete(r);
    }
    if (dst !== null) regs.delete(dst);
    if (insn.opName === "xchg" || insn.opName === "cmpxchg") {
      const sr = normX64Reg(insn.srcReg);
      if (sr !== null) regs.delete(sr);
    }
  };
  if (insn.opClass === "syscall") {
    regs.clear();
    return;
  }

  if (insn.opClass === "lea" && dst !== null && insn.memAccess.length === 1) {
    const ma = insn.memAccess[0]!;
    if (ma.ripRelative && ma.base === null && ma.index === null) {
      const targetVa = codeBaseVa + insn.offset + insn.length + ma.disp;
      if (Number.isSafeInteger(targetVa) && targetVa >= 0) {
        if (insn.opWidth === 64 && insn.dstSubReg === "full64") {
          regs.set(dst, { val: BigInt(targetVa), pcRelative: true });
          return;
        }
        if (insn.opWidth === 32 && insn.dstSubReg === "low32") {
          // 32-bit LEA zero-extends a 32-bit truncated address into the 64-bit register;
          // it is NOT a full 64-bit PC-relative pointer (fails PIE / >4 GiB checks).
          regs.set(dst, { val: BigInt(targetVa) & 0xffffffffn, pcRelative: false });
          return;
        }
      }
    }
    // 16-bit LEA (0x66 prefix, opWidth === 16) preserves upper 48 bits of the destination
    // register, so invalidate the register completely rather than recording a forged pointer.
    clearWritten();
    return;
  }

  if (
    insn.opClass === "mov" &&
    (insn.opName === "mov" || insn.opName === "movabs") &&
    dst !== null &&
    (insn.dstSubReg === "full64" || insn.dstSubReg === "low32") &&
    insn.memAccess.length === 0
  ) {
    if (insn.srcReg !== null) {
      const srcLower = insn.srcReg.toLowerCase();
      const isNarrowSrc =
        /^[a-d][hl]$|^(?:ax|bx|cx|dx|si|di|bp|sp|sil|dil|bpl|spl)$|^r(?:8|9|10|11|12|13|14|15)[bw]$/.test(srcLower);
      const src = isNarrowSrc ? null : normX64Reg(insn.srcReg);
      const sv = src !== null ? regs.get(src) : undefined;
      if (sv !== undefined && (insn.opWidth === 64 || insn.opWidth === 32)) {
        regs.set(dst, {
          val: insn.opWidth === 32 ? sv.val & 0xffffffffn : sv.val,
          pcRelative: insn.opWidth === 64 && sv.pcRelative,
        });
        return;
      }
    } else if (insn.immediate !== null) {
      if (insn.opWidth === 32 && insn.immediate >= 0) {
        regs.set(dst, { val: BigInt(insn.immediate >>> 0), pcRelative: false });
        return;
      }
      if (insn.opWidth === 64 && insn.immediate >= 0) {
        regs.set(dst, { val: BigInt(insn.immediate), pcRelative: false });
        return;
      }
    }
  }

  if (insn.opName === "xor" && dst !== null && insn.srcReg !== null && insn.memAccess.length === 0) {
    const src = normX64Reg(insn.srcReg);
    if (src === dst && (insn.opWidth === 32 || insn.opWidth === 64)) {
      regs.set(dst, { val: 0n, pcRelative: false });
      return;
    }
  }

  clearWritten();
}

function stepArm64Regs(insn: DecodedInsn, codeBaseVa: number, regs: Map<string, TrackedRegVal>): void {
  const dst = normArm64Reg(insn.dstReg);
  const clearWritten = (): void => {
    for (let i = 0; i < insn.writesRegs.length; i++) {
      const r = normArm64Reg(insn.writesRegs[i]!);
      if (r !== null) regs.delete(r);
    }
    if (dst !== null) regs.delete(dst);
  };

  if (insn.opClass === "syscall") {
    regs.clear();
    return;
  }
  if (dst === "xzr") {
    // `xzr`/`wzr` discards writes to itself, but multi-destination and writeback
    // instructions (`ldp xzr, x0, [sp]`, `ldr xzr, [x0], #8`, etc.) still write
    // other registers listed in `insn.writesRegs` and MUST invalidate them.
    clearWritten();
    return;
  }

  if (
    insn.opClass === "adr" &&
    dst !== null &&
    insn.immediate !== null &&
    insn.opWidth === 64 &&
    insn.dstSubReg === "full64" &&
    insn.dstReg !== null &&
    /^x\d+$/i.test(insn.dstReg)
  ) {
    const pcVa = codeBaseVa + insn.offset;
    const va =
      insn.opName === "adrp"
        ? Math.floor(pcVa / 4096) * 4096 + insn.immediate
        : pcVa + insn.immediate;
    if (Number.isSafeInteger(va) && va >= 0) {
      regs.set(dst, { val: BigInt(va), pcRelative: true });
      return;
    }
    clearWritten();
    return;
  }

  if (
    insn.opClass === "mov" &&
    (insn.opName === "movz" || insn.opName === "movn" || insn.opName === "movk") &&
    dst !== null
  ) {
    const word = parseArm64WordFromHex(insn.bytesHex);
    if (word !== null) {
      const cur = regs.get(dst);
      const next = updateArm64WideMove(cur !== undefined ? cur.val : undefined, word);
      if (next !== null) {
        regs.set(dst, { val: next, pcRelative: false });
        return;
      }
    }
    clearWritten();
    return;
  }

  if (
    insn.opClass === "mov" &&
    insn.opName === "mov" &&
    dst !== null &&
    (insn.dstSubReg === "full64" || insn.dstSubReg === "low32") &&
    insn.srcReg !== null &&
    insn.memAccess.length === 0
  ) {
    const src = normArm64Reg(insn.srcReg);
    if (src === "xzr") {
      regs.set(dst, { val: 0n, pcRelative: false });
      return;
    }
    const sv = src !== null ? regs.get(src) : undefined;
    if (sv !== undefined && (insn.opWidth === 64 || insn.opWidth === 32)) {
      regs.set(dst, {
        val: insn.opWidth === 32 ? sv.val & 0xffffffffn : sv.val,
        pcRelative: insn.opWidth === 64 && insn.dstSubReg === "full64" && sv.pcRelative,
      });
      return;
    }
  }

  if (
    insn.opClass === "alu" &&
    insn.opName === "add" &&
    dst !== null &&
    insn.srcReg !== null &&
    insn.immediate !== null &&
    insn.memAccess.length === 0 &&
    insn.opWidth === 64 &&
    insn.dstSubReg === "full64" &&
    insn.srcSubReg === "full64"
  ) {
    const src = normArm64Reg(insn.srcReg);
    const sv = src !== null ? regs.get(src) : undefined;
    if (sv !== undefined) {
      regs.set(dst, {
        val: (sv.val + BigInt(insn.immediate)) & 0xffffffffffffffffn,
        pcRelative: sv.pcRelative,
      });
      return;
    }
  }

  clearWritten();
}

/**
 * Statically verifies every `spawn_worker` (`clone`) call/tail-jump site inside `req.bytes`
 * so worker entry targets and stack sizes are proved before launch (`FB2-04`).
 */
export function verifyNativeCloneCallSites(req: NativeCloneVerifyRequest): NativeCloneVerifyResult {
  const defaultPremises = req.concurrentMemoryModelVerified === true ? [] : ["native_threads_unmodeled"];

  if (req.bytes.length === 0 || !Number.isSafeInteger(req.codeBaseVa) || req.codeBaseVa < 0) {
    return {
      ok: false,
      code: "clone-invalid-input",
      offset: 0,
      message: "bytes must be non-empty and codeBaseVa must be a non-negative safe integer",
      premises: defaultPremises,
    };
  }
  const spawnSet = new Set<number>();
  for (let i = 0; i < req.spawnWorkerEntryVas.length; i++) {
    const va = req.spawnWorkerEntryVas[i]!;
    if (!Number.isSafeInteger(va) || va < 0) {
      return {
        ok: false,
        code: "clone-invalid-input",
        offset: 0,
        message: `invalid spawnWorkerEntryVa ${String(va)}`,
        premises: defaultPremises,
      };
    }
    spawnSet.add(va);
  }
  const verifiedSet = new Set<number>();
  for (let i = 0; i < req.verifiedWorkerEntryVas.length; i++) {
    const va = req.verifiedWorkerEntryVas[i]!;
    if (!Number.isSafeInteger(va) || va <= 0) {
      return {
        ok: false,
        code: "clone-invalid-input",
        offset: 0,
        message: `invalid verifiedWorkerEntryVa ${String(va)}`,
        premises: defaultPremises,
      };
    }
    verifiedSet.add(va);
  }

  const decoded = req.arch === "linux-x86_64" ? decodeLeaf(req.bytes) : decodeArm64Leaf(req.bytes);
  if (!decoded.ok) {
    return {
      ok: false,
      code: "clone-decode-failed",
      offset: decoded.offset,
      message: `${decoded.code}: ${decoded.message}`,
      premises: defaultPremises,
    };
  }

  const insns = decoded.insns;
  const boundaries = collectBlockBoundaryOffsets(insns);
  const insnOffsets = new Set<number>();
  for (let i = 0; i < insns.length; i++) {
    insnOffsets.add(insns[i]!.offset);
  }
  if (req.externalEntryOffsets !== undefined) {
    for (let i = 0; i < req.externalEntryOffsets.length; i++) {
      const extOff = req.externalEntryOffsets[i]!;
      if (!Number.isSafeInteger(extOff) || extOff < 0 || !insnOffsets.has(extOff)) {
        return {
          ok: false,
          code: "clone-misaligned-external-entry",
          offset: Number.isSafeInteger(extOff) && extOff >= 0 ? extOff : 0,
          message: `external branch/call target at offset 0x${(Number.isSafeInteger(extOff) && extOff >= 0 ? extOff : 0).toString(16)} does not land on an instruction boundary`,
          premises: defaultPremises,
        };
      }
      boundaries.add(extOff);
    }
  }
  const spawnRanges = req.spawnWorkerRanges ?? [];
  for (let sr = 0; sr < spawnRanges.length; sr++) {
    const r = spawnRanges[sr]!;
    if (!Number.isSafeInteger(r.startVa) || !Number.isSafeInteger(r.endVa) || r.startVa < 0 || r.endVa <= r.startVa) {
      return {
        ok: false,
        code: "clone-invalid-input",
        offset: 0,
        message: `invalid spawnWorkerRange [${String(r.startVa)}, ${String(r.endVa)})`,
        premises: defaultPremises,
      };
    }
  }
  // Fail closed if any internal branch target lands mid-instruction inside this span.
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (
      (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call") &&
      insn.branchTarget !== null &&
      insn.branchTarget >= 0 &&
      insn.branchTarget < req.bytes.length &&
      !insnOffsets.has(insn.branchTarget)
    ) {
      return {
        ok: false,
        code: "clone-misaligned-external-entry",
        offset: insn.offset,
        message: `internal branch/call at 0x${insn.offset.toString(16)} targets misaligned offset 0x${insn.branchTarget.toString(16)}`,
        premises: defaultPremises,
      };
    }
  }
  const regs = new Map<string, TrackedRegVal>();
  const callSites: VerifiedWorkerCallSite[] = [];
  const observations: SyscallSiteCheck[] = [];

  const workerReg = req.arch === "linux-x86_64" ? "rdi" : "x0";
  const stackReg = req.arch === "linux-x86_64" ? "rdx" : "x2";

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (boundaries.has(insn.offset)) {
      regs.clear();
    }

    if (
      insn.opClass === "jmp_indirect" ||
      insn.opClass === "call_indirect" ||
      ((insn.branchKind === "call" || insn.branchKind === "jmp" || insn.branchKind === "jcc") &&
        insn.branchTarget === null) ||
      (insn.opClass === "ret" &&
        ((req.arch === "linux-aarch64" && insn.srcReg !== "x30") ||
          (req.arch === "linux-x86_64" && insn.bytesHex !== "c3")))
    ) {
      return {
        ok: false,
        code: "clone-indirect-transfer-forbidden",
        offset: insn.offset,
        message: `indirect control transfer '${insn.opName}' at 0x${insn.offset.toString(16)} is forbidden in verified worker launcher`,
        premises: defaultPremises,
      };
    }

    if (
      (insn.branchKind === "call" || insn.branchKind === "jmp" || insn.branchKind === "jcc") &&
      insn.branchTarget !== null
    ) {
      const targetVa = req.codeBaseVa + insn.branchTarget;
      for (let sr = 0; sr < spawnRanges.length; sr++) {
        const range = spawnRanges[sr]!;
        if (targetVa > range.startVa && targetVa < range.endVa) {
          return {
            ok: false,
            code: "clone-interior-spawn-target",
            offset: insn.offset,
            message: `branch/call at 0x${insn.offset.toString(16)} targets interior offset 0x${targetVa.toString(16)} of spawn_worker span [0x${range.startVa.toString(16)}, 0x${range.endVa.toString(16)})`,
            premises: defaultPremises,
          };
        }
      }
      if (spawnSet.has(targetVa)) {
        if (insn.branchKind !== "call") {
          return {
            ok: false,
            code: "clone-non-call-transfer-forbidden",
            offset: insn.offset,
            message: `non-call transfer '${insn.opName}' at 0x${insn.offset.toString(16)} into spawn_worker is forbidden (must use direct call/bl so parent return slot is hardware-established)`,
            premises: defaultPremises,
          };
        }
        const workerTracked = regs.get(workerReg);
        const workerVa = bigintToSafeNonNeg(workerTracked !== undefined ? workerTracked.val : undefined);
        if (workerVa === null || workerTracked === undefined) {
          return {
            ok: false,
            code: "clone-unproved-worker-entry",
            offset: insn.offset,
            message: `spawn_worker call at 0x${insn.offset.toString(16)} has statically unknown ${workerReg} worker entry target`,
            premises: defaultPremises,
          };
        }
        if (req.requirePcRelativeWorkerVa === true && !workerTracked.pcRelative) {
          return {
            ok: false,
            code: "clone-non-pie-worker-entry",
            offset: insn.offset,
            message: `spawn_worker call at 0x${insn.offset.toString(16)} passes non-PC-relative ${workerReg} worker address 0x${workerVa.toString(16)} on PIE image`,
            premises: defaultPremises,
          };
        }
        if (!verifiedSet.has(workerVa)) {
          return {
            ok: false,
            code: "clone-unverified-worker-entry",
            offset: insn.offset,
            message: `spawn_worker call at 0x${insn.offset.toString(16)} passes unverified worker target 0x${workerVa.toString(16)} (must be a verified routine entry VA)`,
            premises: defaultPremises,
          };
        }
        const stackTracked = regs.get(stackReg);
        const stackBytes = bigintToSafeNonNeg(stackTracked !== undefined ? stackTracked.val : undefined);
        if (
          stackBytes === null ||
          stackBytes < SPAWN_WORKER_MIN_STACK_BYTES ||
          stackBytes > SPAWN_WORKER_MAX_STACK_BYTES ||
          stackBytes % SPAWN_WORKER_STACK_ALIGN !== 0
        ) {
          return {
            ok: false,
            code: "clone-invalid-stack-bytes",
            offset: insn.offset,
            message: `spawn_worker call at 0x${insn.offset.toString(16)} requires proved 16-byte-aligned ${stackReg} stack_bytes in [${String(SPAWN_WORKER_MIN_STACK_BYTES)}, ${String(SPAWN_WORKER_MAX_STACK_BYTES)}], got ${String(stackBytes)}`,
            premises: defaultPremises,
          };
        }
        const callVa = req.codeBaseVa + insn.offset;
        callSites.push({
          callOffset: insn.offset,
          callVa,
          targetVa,
          workerEntryVa: workerVa,
          stackBytes,
        });
        observations.push({
          site_id: `clone@0x${callVa.toString(16)}`,
          syscall: "clone",
          worker_entry_va: workerVa,
        });
      }
      if (insn.branchKind === "call") {
        regs.clear();
        continue;
      }
    }

    if (req.arch === "linux-x86_64") {
      stepX64Regs(insn, req.codeBaseVa, regs);
    } else {
      stepArm64Regs(insn, req.codeBaseVa, regs);
    }
  }

  if (observations.length === 0) {
    return { ok: true, callSites: [], premises: [] };
  }

  const contractReport = evaluateSyscallSites(observations, {
    verified_entry_vas: Array.from(verifiedSet),
    allow_unmodeled_native_threads: true,
  });
  if (!contractReport.ok) {
    return {
      ok: false,
      code: "clone-syscall-contract-failed",
      offset: callSites[0]!.callOffset,
      message: contractReport.violations.join("; "),
      premises: contractReport.premises,
    };
  }

  return {
    ok: true,
    callSites,
    premises: defaultPremises,
  };
}
