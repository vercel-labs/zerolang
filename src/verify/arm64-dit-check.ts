/**
 * Static AArch64 `PSTATE.DIT` (ARMv8.4-A FEAT_DIT) preservation & CFG-closure verifier
 * (`P3.2` / `A2-08`).
 *
 * Statically discharges the "routine never clears or modifies `PSTATE.DIT`" sub-premise
 * on `linux-aarch64` machine code by verifying:
 *   1. Raw A64 word scan rejects every `MSR (immediate)` to PSTATE (including `msr dit, #0`/`#1`)
 *      and every `MSR (register)` / `MSRR` / `SYS` / `SYSL` / `ERET*` writing system control
 *      state, except the closed EL0 allowlist `MSR NZCV, Xt` (`S3_3_C4_C2_0`, Arm DDI 0487
 *      C5.2.10 / C6.2.212), which modifies only condition flags N/Z/C/V.
 *   2. Fail-closed `decodeArm64Leaf` decode with zero undecodable words.
 *   3. Decoded-stream check rejects `msr` (outside the closed `NZCV` allowlist), `msrr`/`sys`/
 *      `sysl`/`eret*`, and any explicit `DIT`/`PSTATE` write.
 *   4. Strict CFG closure:
 *      - No syscalls or traps, no uncertified indirect `br`/`blr`, no non-`x30` returns.
 *      - Every branch/call targets a decoded instruction start within the slice, or (for
 *        direct `call`/`jmp`) an explicitly attested DIT-clean callee in `verifiedCallees`.
 *      - Indirect `br` is admitted only when matched by a validated `CertifiedJumpTable`
 *        whose every target lands on a decoded instruction start inside the slice
 *        (closed-world read-only CFI, `jump-tables.ts`).
 *      - `x30` writes outside `bl` are admitted only for PAC ops verified across the full CFG
 *        by `checkArm64PacPairing` (ARMv8.3-A PAC pairing, `bounds.ts`) or `FrameState`-
 *        verified 64-bit `ldp`/`ldr` restores from a proven `saved` `x30` stack slot
 *        (Cousot & Cousot 1977 abstract-interpretation `FrameState`, `domain.ts`).
 *      - No fallthrough past the end of the slice or across gaps.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import type { DecodedInsn } from "../arch/insn.ts";
import { checkArm64PacPairing } from "./bounds.ts";
import { decodeArm64Leaf, readArm64Word } from "./decode-arm64.ts";
import {
  frameAccessRange,
  frameSlotDepth,
  type FlowState,
  type FrameSlot,
  type RegVal,
} from "./domain.ts";
import type { CertifiedJumpTable } from "./jump-tables.ts";

export type Arm64DitCheckOptions = {
  /**
   * Optional per-instruction entry `FlowState`s from `verifyLeafWithStates` (same length as `insns`).
   * Enables `FrameState`-verified `x30` save/restore (`ldp`/`ldr` from a proven `saved` `x30`
   * slot and `regs[30] == saved(30)` at every reachable return and external tail call).
   */
  readonly flowStates?: readonly FlowState[];
  /**
   * Optional set of external direct `call`/`jmp` target offsets (relative to slice byte 0)
   * already independently verified to preserve `PSTATE.DIT` with closed CFGs.
   */
  readonly verifiedCallees?: ReadonlySet<number>;
  /**
   * Optional post-flow certified jump tables (`CertifiedJumpTable` from `jump-tables.ts`).
   * Admits matching `jmp_indirect` (`br xN`) instructions whose targets all land on decoded
   * instruction boundaries inside `insns`.
   */
  readonly certifiedJumpTables?: readonly CertifiedJumpTable[];
};

export type Arm64DitCheckResult =
  | {
      readonly ok: true;
      readonly routinePreservesDit: true;
      readonly checkedInsns: number;
    }
  | {
      readonly ok: false;
      readonly code:
        | "dit-empty-stream"
        | "dit-invalid-length"
        | "dit-decode-failed"
        | "dit-state-write"
        | "dit-unclosed-cfg";
      readonly offset: number;
      readonly message: string;
    };

const ARM64_LR_IDX = 30;
// Arm DDI 0487 C5.2.10 / C6.2.212: `NZCV` (`S3_3_C4_C2_0`) is the ONLY EL0 sysreg in the
// closed `MSR` allowlist (modifies only condition flags N/Z/C/V; never DIT/FPCR/FPSR/PSTATE).
const ARM64_SYSREG_NZCV = 0x5a10;
const ARM64_MSR_NZCV_BASE = 0xd51b4200;

const SAFE_NZCV_WRITE_REGS: ReadonlySet<string> = new Set([
  "nzcv",
  "s3_3_c4_c2_0",
  "flags",
]);

const FORBIDDEN_DIT_OPS: ReadonlySet<string> = new Set([
  "msr",
  "msrr",
  "sys",
  "sysl",
  "eret",
  "eretaa",
  "eretab",
]);

const FORBIDDEN_CFG_OPS: ReadonlySet<string> = new Set([
  "svc",
  "hvc",
  "smc",
  "brk",
  "hlt",
  "br",
  "blr",
  "braa",
  "brab",
  "blraa",
  "blrab",
  "braaz",
  "brabz",
  "blraaz",
  "blrabz",
]);

const FORBIDDEN_DIT_REGS: ReadonlySet<string> = new Set([
  "dit",
  "pstate",
  "pstate.dit",
  "s3_3_c4_c2_5",
]);

function isLinkReg(reg: string): boolean {
  const lower = reg.toLowerCase();
  return lower === "x30" || lower === "w30" || lower === "lr";
}

function parseA64WordFromBytesHex(bytesHex: string): number | null {
  let compact = "";
  for (let i = 0; i < bytesHex.length; i++) {
    const ch = bytesHex.charAt(i);
    if (ch !== " " && ch !== "\t") compact += ch;
  }
  if (compact.length !== 8) return null;
  const b0 = parseInt(compact.slice(0, 2), 16);
  const b1 = parseInt(compact.slice(2, 4), 16);
  const b2 = parseInt(compact.slice(4, 6), 16);
  const b3 = parseInt(compact.slice(6, 8), 16);
  if (
    !Number.isInteger(b0) ||
    !Number.isInteger(b1) ||
    !Number.isInteger(b2) ||
    !Number.isInteger(b3) ||
    b0 < 0 ||
    b1 < 0 ||
    b2 < 0 ||
    b3 < 0
  ) {
    return null;
  }
  return (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
}

/**
 * Closed allowlist for decoded AArch64 `MSR` instructions: admits ONLY `MSR NZCV, Xt`
 * (`S3_3_C4_C2_0`, `0xd51b4200..0xd51b421f`). Rejects `DIT`, `FPCR`, `FPSR`, `PSTATE`,
 * and every unknown or unattested sysreg fail-closed.
 */
export function isAllowedArm64NzcvMsr(insn: DecodedInsn): boolean {
  if (insn.opName.toLowerCase() !== "msr") return false;
  let hasExplicitNzcvWriteReg = false;
  const writes: readonly string[] = insn.writesRegs;
  for (let r = 0; r < writes.length; r++) {
    const reg = (writes[r] as string).toLowerCase();
    if (!SAFE_NZCV_WRITE_REGS.has(reg)) return false;
    if (reg === "nzcv" || reg === "s3_3_c4_c2_0") {
      hasExplicitNzcvWriteReg = true;
    }
  }
  if (insn.immediate !== null && insn.immediate !== ARM64_SYSREG_NZCV) {
    return false;
  }
  if (
    insn.immediateU32 !== undefined &&
    insn.immediateU32 !== null &&
    insn.immediateU32 !== ARM64_SYSREG_NZCV
  ) {
    return false;
  }
  const word = parseA64WordFromBytesHex(insn.bytesHex);
  const rawWordProvesNzcv =
    word !== null && word !== 0 && ((word & 0xffffffe0) >>> 0) === ARM64_MSR_NZCV_BASE;
  if (word !== null && word !== 0 && !rawWordProvesNzcv) {
    return false;
  }
  return (
    rawWordProvesNzcv ||
    insn.immediate === ARM64_SYSREG_NZCV ||
    insn.immediateU32 === ARM64_SYSREG_NZCV ||
    hasExplicitNzcvWriteReg
  );
}

function isRawPstateOrDitWriteWord(word: number): boolean {
  // Explicit closed allowlist: `MSR NZCV, Xt` (`S3_3_C4_C2_0`, 0xd51b4200..0xd51b421f)
  // writes only EL0 condition flags N/Z/C/V (Arm DDI 0487 C5.2.10).
  if (((word & 0xffffffe0) >>> 0) === ARM64_MSR_NZCV_BASE) return false;
  // MSR (immediate) to PSTATE: 1101 0101 0000 0 op1[2:0] 0100 CRm[3:0] op2[2:0] 11111
  if (((word & 0xfff8f01f) >>> 0) === 0xd500401f) return true;
  // MSR (register): 1101 0101 0001 o0 op1[2:0] CRn[3:0] CRm[3:0] op2[2:0] Rt[4:0]
  if (((word & 0xfff00000) >>> 0) === 0xd5100000) return true;
  // MSRR (128-bit system register write, FEAT_D128): 1101 0101 0101 ...
  if (((word & 0xfff00000) >>> 0) === 0xd5500000) return true;
  // SYS / SYSL: 1101 0101 00L0 1 op1[2:0] CRn[3:0] CRm[3:0] op2[2:0] Rt[4:0]
  if (((word & 0xfff80000) >>> 0) === 0xd5080000) return true;
  if (((word & 0xfff80000) >>> 0) === 0xd5280000) return true;
  // ERET / ERETAA / ERETAB (restores SPSR_ELx into PSTATE, including PSTATE.DIT)
  if (((word & 0xffc00000) >>> 0) === 0xd6800000) return true;
  return false;
}

function isSavedLrVal(v: RegVal | undefined): boolean {
  return v !== undefined && v.tag === "saved" && v.origReg === ARM64_LR_IDX;
}

function isSavedLrSlot(slot: FrameSlot | undefined): boolean {
  if (slot === undefined) return false;
  if (slot.kind === "savedReg") return slot.origReg === ARM64_LR_IDX;
  if (slot.kind === "spill") return isSavedLrVal(slot.value);
  return false;
}

function isValidArm64FlowState(state: FlowState | null | undefined): state is FlowState {
  return (
    state !== null &&
    state !== undefined &&
    Array.isArray(state.regs) &&
    state.regs.length > ARM64_LR_IDX &&
    state.frame !== null &&
    state.frame !== undefined &&
    typeof state.frame.rspOffset === "number" &&
    typeof state.frame.frameAlloc === "number" &&
    state.frame.slots instanceof Map
  );
}

/**
 * Verifies that an AArch64 `ldp`/`ldr` writing `x30` loads directly from a `FrameState`-proven
 * saved `x30` stack slot (Cousot & Cousot 1977 abstract-interpretation `FrameState`).
 */
function isVerifiedArm64LrRestore(insn: DecodedInsn, state: FlowState | null | undefined): boolean {
  if (!isValidArm64FlowState(state)) return false;
  if (insn.opClass !== "mov" || insn.opWidth !== 64) return false;
  const opLower = insn.opName.toLowerCase();
  if (opLower !== "ldp" && opLower !== "ldr") return false;

  let memIdx = -1;
  if (opLower === "ldr") {
    if (insn.dstReg === null || !isLinkReg(insn.dstReg) || insn.memAccess.length !== 1) {
      return false;
    }
    memIdx = 0;
  } else {
    if (insn.memAccess.length !== 2) return false;
    const loadsDst = insn.dstReg !== null && isLinkReg(insn.dstReg);
    const loadsSrc2 = insn.srcReg2 !== null && isLinkReg(insn.srcReg2);
    if (loadsDst && loadsSrc2) return false;
    if (loadsDst) memIdx = 0;
    else if (loadsSrc2) memIdx = 1;
    else return false;
  }

  const acc = insn.memAccess[memIdx]!;
  if (
    acc.kind !== "read" ||
    acc.ripRelative ||
    acc.base === null ||
    acc.base.toLowerCase() !== "sp" ||
    acc.index !== null ||
    acc.width !== 8
  ) {
    return false;
  }

  const frame = state.frame;
  const effectiveRspOffset =
    insn.writeback === "pre" ? frame.rspOffset - insn.stackDelta : frame.rspOffset;
  if (!Number.isSafeInteger(effectiveRspOffset) || effectiveRspOffset < 8) return false;

  const range = frameAccessRange(frame, acc.disp, 8);
  if (frameSlotDepth(range.lo) !== range.hi) return false;
  const depth = range.hi;
  if (depth < 8 || depth > effectiveRspOffset || depth > frame.frameAlloc) return false;

  return isSavedLrSlot(frame.slots.get(depth));
}

function validateCertifiedJumpTables(
  insns: readonly DecodedInsn[],
  offsetToIndex: ReadonlyMap<number, number>,
  tables: readonly CertifiedJumpTable[] | undefined,
): Map<number, readonly number[]> | { readonly errorOffset: number; readonly message: string } {
  const byJmpOffset = new Map<number, readonly number[]>();
  if (tables === undefined || tables.length === 0) return byJmpOffset;
  for (let t = 0; t < tables.length; t++) {
    const tbl = tables[t]!;
    if (byJmpOffset.has(tbl.jmpOffset)) {
      return {
        errorOffset: tbl.jmpOffset,
        message: `duplicate certified jump table for indirect branch at 0x${toHexOffset(tbl.jmpOffset)}`,
      };
    }
    const jmpIdx = offsetToIndex.get(tbl.jmpOffset);
    if (jmpIdx === undefined || jmpIdx !== tbl.jmpIndex) {
      return {
        errorOffset: Number.isSafeInteger(tbl.jmpOffset) ? tbl.jmpOffset : 0,
        message: `certified jump table jmpOffset/jmpIndex mismatch at 0x${toHexOffset(tbl.jmpOffset)}`,
      };
    }
    const jmpInsn = insns[jmpIdx]!;
    if (jmpInsn.opClass !== "jmp_indirect" || jmpInsn.opName.toLowerCase() !== "br") {
      return {
        errorOffset: jmpInsn.offset,
        message: `certified jump table at 0x${toHexOffset(jmpInsn.offset)} must bind an AArch64 'br' jmp_indirect`,
      };
    }
    if (
      !Number.isSafeInteger(tbl.entryCount) ||
      tbl.entryCount <= 0 ||
      tbl.targetOffsets.length !== tbl.entryCount ||
      tbl.targetIndices.length !== tbl.entryCount
    ) {
      return {
        errorOffset: jmpInsn.offset,
        message: `certified jump table at 0x${toHexOffset(jmpInsn.offset)} has empty or inconsistent target table`,
      };
    }
    const targetIdxs: number[] = [];
    for (let k = 0; k < tbl.targetOffsets.length; k++) {
      const targetOff = tbl.targetOffsets[k]!;
      const targetIdx = offsetToIndex.get(targetOff);
      if (targetIdx === undefined || targetIdx !== tbl.targetIndices[k]) {
        return {
          errorOffset: jmpInsn.offset,
          message: `certified jump table target ${String(targetOff)} at 0x${toHexOffset(jmpInsn.offset)} escapes verified slice`,
        };
      }
      if (targetIdxs.indexOf(targetIdx) < 0) {
        targetIdxs.push(targetIdx);
      }
    }
    byJmpOffset.set(tbl.jmpOffset, targetIdxs);
  }
  return byJmpOffset;
}

function toHexOffset(n: number): string {
  const digits = "0123456789abcdef";
  if (!Number.isSafeInteger(n) || n < 0) return String(n);
  if (n === 0) return "0";
  let v = n;
  let out = "";
  while (v > 0) {
    out = digits.charAt(v % 16) + out;
    v = Math.floor(v / 16);
  }
  return out;
}

/**
 * Checks a pre-decoded AArch64 instruction stream for `PSTATE.DIT` preservation and CFG closure.
 */
export function checkDecodedArm64DitPreserved(
  insns: readonly DecodedInsn[],
  options?: Arm64DitCheckOptions,
): Arm64DitCheckResult {
  if (insns.length === 0) {
    return {
      ok: false,
      code: "dit-empty-stream",
      offset: 0,
      message: "empty AArch64 instruction stream cannot discharge DIT preservation",
    };
  }

  for (let i = 0; i < insns.length; i++) {
    const insn: DecodedInsn = insns[i] as DecodedInsn;
    const opLower = insn.opName.toLowerCase();
    if (FORBIDDEN_DIT_OPS.has(opLower)) {
      if (opLower === "msr" && isAllowedArm64NzcvMsr(insn)) {
        continue;
      }
      return {
        ok: false,
        code: "dit-state-write",
        offset: insn.offset,
        message: `instruction '${insn.opName}' at 0x${toHexOffset(insn.offset)} may modify PSTATE.DIT`,
      };
    }
    const writes: readonly string[] = insn.writesRegs;
    for (let r = 0; r < writes.length; r++) {
      const regName: string = writes[r] as string;
      const reg = regName.toLowerCase();
      if (FORBIDDEN_DIT_REGS.has(reg)) {
        return {
          ok: false,
          code: "dit-state-write",
          offset: insn.offset,
          message: `instruction '${insn.opName}' at 0x${toHexOffset(insn.offset)} writes '${regName}'`,
        };
      }
    }
  }

  const flowStates = options?.flowStates;
  if (flowStates !== undefined && flowStates.length !== insns.length) {
    return {
      ok: false,
      code: "dit-unclosed-cfg",
      offset: 0,
      message: `flowStates length ${String(flowStates.length)} disagrees with instruction count ${String(insns.length)}`,
    };
  }

  const offsetToIndex = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    const insn: DecodedInsn = insns[i] as DecodedInsn;
    if (!Number.isSafeInteger(insn.offset) || insn.offset < 0 || insn.offset % 4 !== 0) {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: Number.isSafeInteger(insn.offset) ? insn.offset : 0,
        message: `instruction '${insn.opName}' has invalid AArch64 offset ${String(insn.offset)}`,
      };
    }
    if (insn.length !== 4) {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: insn.offset,
        message: `instruction '${insn.opName}' at 0x${toHexOffset(insn.offset)} has non-A64 length ${String(insn.length)}`,
      };
    }
    if (offsetToIndex.has(insn.offset)) {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: insn.offset,
        message: `duplicate instruction offset 0x${toHexOffset(insn.offset)} in decoded stream`,
      };
    }
    offsetToIndex.set(insn.offset, i);
  }

  const validatedJt = validateCertifiedJumpTables(
    insns,
    offsetToIndex,
    options?.certifiedJumpTables,
  );
  if (!(validatedJt instanceof Map)) {
    return {
      ok: false,
      code: "dit-unclosed-cfg",
      offset: validatedJt.errorOffset,
      message: validatedJt.message,
    };
  }

  const verifiedCallees = options?.verifiedCallees;
  const succ: number[][] = [];
  for (let i = 0; i < insns.length; i++) succ.push([]);

  let hasPac = false;
  let hasCall = false;
  const externalTailIndices: number[] = [];
  const retIndices: number[] = [];

  for (let i = 0; i < insns.length; i++) {
    const insn: DecodedInsn = insns[i] as DecodedInsn;
    const opLower = insn.opName.toLowerCase();
    const certifiedTargets = validatedJt.get(insn.offset);
    const isCertifiedJumpTable = certifiedTargets !== undefined;

    if (
      insn.opClass === "pac" ||
      opLower === "retaa" ||
      opLower === "retab"
    ) {
      hasPac = true;
    }

    if (
      insn.opClass === "syscall" ||
      insn.opClass === "trap" ||
      (!isCertifiedJumpTable && FORBIDDEN_CFG_OPS.has(opLower))
    ) {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: insn.offset,
        message: `control/exception instruction '${insn.opName}' at 0x${toHexOffset(insn.offset)} leaves routine boundary`,
      };
    }
    if (
      insn.opClass === "call_indirect" ||
      (insn.opClass === "jmp_indirect" && !isCertifiedJumpTable)
    ) {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: insn.offset,
        message: `indirect transfer '${insn.opName}' at 0x${toHexOffset(insn.offset)} escapes DIT scan`,
      };
    }

    const isRet = insn.opClass === "ret" || insn.branchKind === "ret";
    if (isRet) {
      if (insn.srcReg !== null && !isLinkReg(insn.srcReg)) {
        return {
          ok: false,
          code: "dit-unclosed-cfg",
          offset: insn.offset,
          message: `non-LR return '${insn.opName} ${insn.srcReg}' at 0x${toHexOffset(insn.offset)} escapes DIT scan`,
        };
      }
      retIndices.push(i);
    }

    if (insn.branchKind === "call") {
      hasCall = true;
    } else if (insn.opClass !== "pac") {
      let overwritesLr = insn.dstReg !== null && isLinkReg(insn.dstReg);
      if (!overwritesLr) {
        const writes: readonly string[] = insn.writesRegs;
        for (let r = 0; r < writes.length; r++) {
          if (isLinkReg(writes[r] as string)) {
            overwritesLr = true;
            break;
          }
        }
      }
      if (overwritesLr) {
        const stateAtInsn = flowStates !== undefined ? flowStates[i] : undefined;
        if (!isVerifiedArm64LrRestore(insn, stateAtInsn)) {
          return {
            ok: false,
            code: "dit-unclosed-cfg",
            offset: insn.offset,
            message: `instruction '${insn.opName}' at 0x${toHexOffset(insn.offset)} overwrites link register x30 without a FrameState-verified restore`,
          };
        }
      }
    }

    if (isCertifiedJumpTable) {
      for (let t = 0; t < certifiedTargets.length; t++) {
        succ[i]!.push(certifiedTargets[t]!);
      }
      continue;
    }

    if (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call") {
      const target = insn.branchTarget;
      const targetIdx = target !== null ? offsetToIndex.get(target) : undefined;
      if (targetIdx !== undefined) {
        if (insn.branchKind === "jmp" || insn.branchKind === "jcc") {
          succ[i]!.push(targetIdx);
        }
      } else if (
        (insn.branchKind === "call" || insn.branchKind === "jmp") &&
        target !== null &&
        verifiedCallees !== undefined &&
        verifiedCallees.has(target)
      ) {
        if (insn.branchKind === "jmp") {
          externalTailIndices.push(i);
        }
      } else {
        return {
          ok: false,
          code: "dit-unclosed-cfg",
          offset: insn.offset,
          message: `${insn.branchKind} target ${String(insn.branchTarget)} at 0x${toHexOffset(insn.offset)} escapes verified slice`,
        };
      }
    }

    if (!isRet && insn.branchKind !== "jmp") {
      const fallthroughOffset = insn.offset + insn.length;
      const fallIdx = offsetToIndex.get(fallthroughOffset);
      if (fallIdx === undefined) {
        return {
          ok: false,
          code: "dit-unclosed-cfg",
          offset: insn.offset,
          message: `instruction '${insn.opName}' at 0x${toHexOffset(insn.offset)} falls through into unscanned offset 0x${toHexOffset(fallthroughOffset)}`,
        };
      }
      if (succ[i]!.indexOf(fallIdx) < 0) {
        succ[i]!.push(fallIdx);
      }
    }
  }

  // Compute reachability from routine entry (offset 0 if present, otherwise index 0).
  const entryIdx = offsetToIndex.get(0) ?? 0;
  const reachable: boolean[] = new Array<boolean>(insns.length).fill(false);
  const bfs: number[] = [entryIdx];
  reachable[entryIdx] = true;
  for (let head = 0; head < bfs.length; head++) {
    const cur = bfs[head]!;
    const nexts = succ[cur]!;
    for (let s = 0; s < nexts.length; s++) {
      const nxt = nexts[s]!;
      if (!reachable[nxt]) {
        reachable[nxt] = true;
        bfs.push(nxt);
      }
    }
  }

  // PAC-protected routines with calls require FrameState proof that x30 is restored before auth/ret.
  if (hasPac && hasCall && flowStates === undefined) {
    return {
      ok: false,
      code: "dit-unclosed-cfg",
      offset: insns[entryIdx]!.offset,
      message: "PAC-protected AArch64 routine with calls requires FrameState-verified x30 restoration",
    };
  }

  // Verify symmetric ARMv8.3-A PAC signing/authentication pairing across the full CFG
  // (including certified jump-table edges and external tail calls).
  if (hasPac) {
    const pacErr = checkArm64PacPairing(insns, { succ }, reachable, entryIdx);
    if (pacErr !== null && !pacErr.ok) {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: pacErr.offset,
        message: `PAC pairing violation: ${pacErr.message}`,
      };
    }
  }

  // When FlowStates are provided, verify x30 holds its exact entry saved value at every
  // reachable return and external tail-call site.
  if (flowStates !== undefined) {
    for (let r = 0; r < retIndices.length; r++) {
      const idx = retIndices[r]!;
      if (!reachable[idx]) continue;
      const st = flowStates[idx];
      if (!isValidArm64FlowState(st) || !isSavedLrVal(st.regs[ARM64_LR_IDX])) {
        const retInsn = insns[idx]!;
        return {
          ok: false,
          code: "dit-unclosed-cfg",
          offset: retInsn.offset,
          message: `return '${retInsn.opName}' at 0x${toHexOffset(retInsn.offset)} does not have FrameState-verified entry x30`,
        };
      }
    }
    for (let t = 0; t < externalTailIndices.length; t++) {
      const idx = externalTailIndices[t]!;
      if (!reachable[idx]) continue;
      const st = flowStates[idx];
      if (!isValidArm64FlowState(st) || !isSavedLrVal(st.regs[ARM64_LR_IDX])) {
        const tailInsn = insns[idx]!;
        return {
          ok: false,
          code: "dit-unclosed-cfg",
          offset: tailInsn.offset,
          message: `external tail call '${tailInsn.opName}' at 0x${toHexOffset(tailInsn.offset)} does not have FrameState-verified entry x30`,
        };
      }
    }
  }

  return {
    ok: true,
    routinePreservesDit: true,
    checkedInsns: insns.length,
  };
}

/**
 * Verifies raw AArch64 machine-code bytes never clear/write `PSTATE.DIT` and have closed CFG.
 */
export function checkBytesArm64DitPreserved(
  bytes: readonly number[],
  options?: Arm64DitCheckOptions,
): Arm64DitCheckResult {
  if (!Array.isArray(bytes) || bytes.length === 0) {
    return {
      ok: false,
      code: "dit-empty-stream",
      offset: 0,
      message: "empty byte array cannot discharge DIT preservation",
    };
  }
  if (bytes.length % 4 !== 0) {
    return {
      ok: false,
      code: "dit-invalid-length",
      offset: bytes.length - (bytes.length % 4),
      message: `AArch64 instruction byte length ${String(bytes.length)} must be a multiple of 4`,
    };
  }
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (!Number.isInteger(b) || b < 0 || b > 255) {
      return {
        ok: false,
        code: "dit-decode-failed",
        offset: i - (i % 4),
        message: `invalid byte value ${String(b)} at offset 0x${i.toString(16)}`,
      };
    }
  }
  for (let off = 0; off < bytes.length; off += 4) {
    const word = readArm64Word(bytes, off);
    if (isRawPstateOrDitWriteWord(word)) {
      return {
        ok: false,
        code: "dit-state-write",
        offset: off,
        message: `raw A64 system/PSTATE word 0x${word.toString(16).padStart(8, "0")} at 0x${off.toString(16)} may modify PSTATE.DIT`,
      };
    }
  }

  const decoded = decodeArm64Leaf(bytes);
  if (!decoded.ok) {
    return {
      ok: false,
      code: "dit-decode-failed",
      offset: decoded.offset,
      message: `${decoded.code}: ${decoded.message}`,
    };
  }
  return checkDecodedArm64DitPreserved(decoded.insns, options);
}
