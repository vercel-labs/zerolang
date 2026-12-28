/**
 * Static AArch64 `PSTATE.DIT` (ARMv8.4-A FEAT_DIT) preservation & CFG-closure verifier
 * (`P3.2` / `A2-08`).
 *
 * Statically discharges the "routine never clears or modifies `PSTATE.DIT`" sub-premise
 * on `linux-aarch64` machine code by verifying:
 *   1. Raw A64 word scan rejects every `MSR (immediate)` to PSTATE (including `msr dit, #0`/`#1`)
 *      and every `MSR (register)` writing `DIT` (`S3_3_C4_C2_5`) or system control state.
 *   2. Fail-closed `decodeArm64Leaf` decode with zero undecodable words.
 *   3. Decoded-stream check rejects `msr`/`sys`/`sysl` and any explicit `DIT`/`PSTATE` write.
 *   4. Strict CFG closure: no syscalls, no indirect `br`/`blr`, no non-`x30` returns,
 *      every branch/call targets a decoded instruction start within the slice, and no
 *      fallthrough past the end of the slice.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import type { DecodedInsn } from "../arch/insn.ts";
import { decodeArm64Leaf, readArm64Word } from "./decode-arm64.ts";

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

const FORBIDDEN_DIT_OPS: ReadonlySet<string> = new Set([
  "msr",
  "sys",
  "sysl",
  "eret",
  "eretaa",
  "eretab",
]);

const FORBIDDEN_DIT_REGS: ReadonlySet<string> = new Set([
  "dit",
  "pstate",
  "pstate.dit",
  "s3_3_c4_c2_5",
]);

function isRawPstateOrDitWriteWord(word: number): boolean {
  // MSR (immediate) to PSTATE: 1101 0101 0000 0 op1[2:0] 0100 CRm[3:0] op2[2:0] 11111
  if (((word & 0xfff8f01f) >>> 0) === 0xd500401f) return true;
  // MSR (register): 1101 0101 0001 o0 op1[2:0] CRn[3:0] CRm[3:0] op2[2:0] Rt[4:0]
  if (((word & 0xfff00000) >>> 0) === 0xd5100000) return true;
  return false;
}

/**
 * Checks a pre-decoded AArch64 instruction stream for `PSTATE.DIT` preservation and CFG closure.
 */
export function checkDecodedArm64DitPreserved(insns: readonly DecodedInsn[]): Arm64DitCheckResult {
  if (!Array.isArray(insns) || insns.length === 0) {
    return {
      ok: false,
      code: "dit-empty-stream",
      offset: 0,
      message: "empty AArch64 instruction stream cannot discharge DIT preservation",
    };
  }

  const insnOffsets = new Set<number>();
  for (let i = 0; i < insns.length; i++) {
    insnOffsets.add(insns[i]!.offset);
  }

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const opLower = insn.opName.toLowerCase();
    if (FORBIDDEN_DIT_OPS.has(opLower)) {
      return {
        ok: false,
        code: "dit-state-write",
        offset: insn.offset,
        message: `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} may modify PSTATE.DIT`,
      };
    }
    for (let r = 0; r < insn.writesRegs.length; r++) {
      const reg = insn.writesRegs[r]!.toLowerCase();
      if (FORBIDDEN_DIT_REGS.has(reg)) {
        return {
          ok: false,
          code: "dit-state-write",
          offset: insn.offset,
          message: `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} writes '${insn.writesRegs[r]!}'`,
        };
      }
    }
    if (insn.opClass === "syscall") {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: insn.offset,
        message: `syscall '${insn.opName}' at 0x${insn.offset.toString(16)} leaves routine boundary`,
      };
    }
    if (insn.opClass === "jmp_indirect" || insn.opClass === "call_indirect") {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: insn.offset,
        message: `indirect transfer '${insn.opName}' at 0x${insn.offset.toString(16)} escapes DIT scan`,
      };
    }
    if (insn.opClass === "ret" && insn.srcReg !== null && insn.srcReg !== "x30") {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: insn.offset,
        message: `non-LR return '${insn.opName} ${insn.srcReg}' at 0x${insn.offset.toString(16)} escapes DIT scan`,
      };
    }
    if (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call") {
      if (insn.branchTarget === null || !insnOffsets.has(insn.branchTarget)) {
        return {
          ok: false,
          code: "dit-unclosed-cfg",
          offset: insn.offset,
          message: `${insn.branchKind} target ${String(insn.branchTarget)} at 0x${insn.offset.toString(16)} escapes verified slice`,
        };
      }
    }
  }

  const last = insns[insns.length - 1]!;
  if (last.opClass !== "ret" && last.branchKind !== "jmp") {
    return {
      ok: false,
      code: "dit-unclosed-cfg",
      offset: last.offset,
      message: `instruction '${last.opName}' at 0x${last.offset.toString(16)} falls through past end of slice`,
    };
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
export function checkBytesArm64DitPreserved(bytes: readonly number[]): Arm64DitCheckResult {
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
  for (let off = 0; off < bytes.length; off += 4) {
    const word = readArm64Word(bytes, off);
    if (isRawPstateOrDitWriteWord(word)) {
      return {
        ok: false,
        code: "dit-state-write",
        offset: off,
        message: `raw A64 MSR word 0x${word.toString(16).padStart(8, "0")} at 0x${off.toString(16)} may modify PSTATE.DIT`,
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
  return checkDecodedArm64DitPreserved(decoded.insns);
}
