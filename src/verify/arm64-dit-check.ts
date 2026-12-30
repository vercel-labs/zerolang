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

function isRawPstateOrDitWriteWord(word: number): boolean {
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
export function checkDecodedArm64DitPreserved(insns: readonly DecodedInsn[]): Arm64DitCheckResult {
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

  const insnOffsets = new Set<number>();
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
    if (insnOffsets.has(insn.offset)) {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: insn.offset,
        message: `duplicate instruction offset 0x${toHexOffset(insn.offset)} in decoded stream`,
      };
    }
    insnOffsets.add(insn.offset);
  }

  for (let i = 0; i < insns.length; i++) {
    const insn: DecodedInsn = insns[i] as DecodedInsn;
    const opLower = insn.opName.toLowerCase();
    if (insn.opClass === "syscall" || insn.opClass === "trap" || FORBIDDEN_CFG_OPS.has(opLower)) {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: insn.offset,
        message: `control/exception instruction '${insn.opName}' at 0x${toHexOffset(insn.offset)} leaves routine boundary`,
      };
    }
    if (insn.opClass === "jmp_indirect" || insn.opClass === "call_indirect") {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: insn.offset,
        message: `indirect transfer '${insn.opName}' at 0x${toHexOffset(insn.offset)} escapes DIT scan`,
      };
    }
    const isRet = insn.opClass === "ret" || insn.branchKind === "ret";
    if (isRet && insn.srcReg !== null && !isLinkReg(insn.srcReg)) {
      return {
        ok: false,
        code: "dit-unclosed-cfg",
        offset: insn.offset,
        message: `non-LR return '${insn.opName} ${insn.srcReg}' at 0x${toHexOffset(insn.offset)} escapes DIT scan`,
      };
    }
    if (insn.branchKind !== "call") {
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
        return {
          ok: false,
          code: "dit-unclosed-cfg",
          offset: insn.offset,
          message: `instruction '${insn.opName}' at 0x${toHexOffset(insn.offset)} overwrites link register x30, allowing indirect return escape`,
        };
      }
    }
    if (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call") {
      if (insn.branchTarget === null || !insnOffsets.has(insn.branchTarget)) {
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
      if (!insnOffsets.has(fallthroughOffset)) {
        return {
          ok: false,
          code: "dit-unclosed-cfg",
          offset: insn.offset,
          message: `instruction '${insn.opName}' at 0x${toHexOffset(insn.offset)} falls through into unscanned offset 0x${toHexOffset(fallthroughOffset)}`,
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
  return checkDecodedArm64DitPreserved(decoded.insns);
}
