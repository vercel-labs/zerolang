/**
 * Static `A-FPENV` no-write checker for x86-64 (`MXCSR` / x87 `FCW`) and AArch64 (`FPCR` / `FPSR`).
 *
 * Statically discharges the "routine does not modify floating-point rounding/FTZ/exception
 * control registers" sub-premise of `A-FPENV` (`fp_env_default_rne_unattested`), while
 * enforcing CFG closure so execution cannot jump into instruction immediates or unchecked
 * external code.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import type { DecodedInsn } from "../arch/insn.ts";
import { decodeArm64Leaf } from "./decode-arm64.ts";
import { decodeLeaf } from "./decode-x64.ts";

export type FpEnvCheckArch = "linux-x86_64" | "linux-aarch64";

export type FpEnvCheckResult =
  | {
      readonly ok: true;
      readonly routineModifiesFpEnv: false;
      readonly checkedInsns: number;
    }
  | {
      readonly ok: false;
      readonly code:
        | "fp-env-empty-stream"
        | "fp-env-decode-failed"
        | "fp-env-control-write"
        | "fp-env-unclosed-cfg";
      readonly offset: number;
      readonly message: string;
    };

const X64_FP_CTRL_WRITE_OPS: ReadonlySet<string> = new Set([
  "ldmxcsr",
  "vldmxcsr",
  "fldcw",
  "fldenv",
  "fldenvd",
  "fldenvw",
  "fnstenv",
  "fstenv",
  "fnstenvd",
  "fstenvd",
  "fnstenvw",
  "fstenvw",
  "fnsave",
  "fsave",
  "fnsaved",
  "fsaved",
  "fnsavew",
  "fsavew",
  "fninit",
  "finit",
  "frstor",
  "frstord",
  "frstorw",
  "fsetpm",
  "fxrstor",
  "fxrstor64",
  "xrstor",
  "xrstor64",
  "xrstors",
  "xrstors64",
]);

const ARM64_FP_CTRL_WRITE_OPS: ReadonlySet<string> = new Set([
  "msr",
]);

const FP_CTRL_REG_NAMES: ReadonlySet<string> = new Set([
  "mxcsr",
  "fcw",
  "fpcr",
  "fpsr",
]);

/**
 * Checks a pre-decoded instruction stream for:
 * 1. Any instruction that writes FP control/status registers (`MXCSR`, `FCW`, `FPCR`, `FPSR`),
 * 2. Strict CFG closure: no indirect branches/calls, no branches/calls landing mid-instruction
 *    or outside the decoded slice, and no fallthrough past the end of the slice.
 */
export function checkDecodedFpEnvNoWrite(
  arch: FpEnvCheckArch,
  insns: readonly DecodedInsn[],
): FpEnvCheckResult {
  if (insns.length === 0) {
    return {
      ok: false,
      code: "fp-env-empty-stream",
      offset: 0,
      message: "empty instruction stream cannot discharge FP-env no-write",
    };
  }

  const insnOffsets = new Set<number>();
  for (let i = 0; i < insns.length; i++) {
    insnOffsets.add(insns[i]!.offset);
  }

  const forbiddenOps = arch === "linux-x86_64" ? X64_FP_CTRL_WRITE_OPS : ARM64_FP_CTRL_WRITE_OPS;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const opLower = insn.opName.toLowerCase();
    if (forbiddenOps.has(opLower)) {
      return {
        ok: false,
        code: "fp-env-control-write",
        offset: insn.offset,
        message: `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} may modify FP control state`,
      };
    }
    for (let r = 0; r < insn.writesRegs.length; r++) {
      const regLower = (insn.writesRegs[r] as string).toLowerCase();
      if (FP_CTRL_REG_NAMES.has(regLower)) {
        return {
          ok: false,
          code: "fp-env-control-write",
          offset: insn.offset,
          message: `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} writes FP control register '${regLower}'`,
        };
      }
    }

    if (insn.opClass === "syscall") {
      return {
        ok: false,
        code: "fp-env-unclosed-cfg",
        offset: insn.offset,
        message: `syscall at 0x${insn.offset.toString(16)} leaves routine boundary`,
      };
    }
    if (insn.opClass === "jmp_indirect" || insn.opClass === "call_indirect") {
      return {
        ok: false,
        code: "fp-env-unclosed-cfg",
        offset: insn.offset,
        message: `indirect control transfer '${insn.opName}' at 0x${insn.offset.toString(16)} escapes FP-env scan`,
      };
    }
    if (arch === "linux-aarch64" && insn.opClass === "ret" && insn.srcReg !== null && insn.srcReg !== "x30") {
      return {
        ok: false,
        code: "fp-env-unclosed-cfg",
        offset: insn.offset,
        message: `non-LR return '${insn.opName} ${insn.srcReg}' at 0x${insn.offset.toString(16)} escapes FP-env scan`,
      };
    }
    if (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call") {
      if (insn.branchTarget === null || !insnOffsets.has(insn.branchTarget)) {
        return {
          ok: false,
          code: "fp-env-unclosed-cfg",
          offset: insn.offset,
          message: `${insn.branchKind} target ${String(insn.branchTarget)} at 0x${insn.offset.toString(16)} lands mid-instruction or outside verified slice`,
        };
      }
    }
  }

  const last = insns[insns.length - 1]!;
  if (last.opClass !== "ret" && last.branchKind !== "jmp") {
    return {
      ok: false,
      code: "fp-env-unclosed-cfg",
      offset: last.offset,
      message: `instruction '${last.opName}' at 0x${last.offset.toString(16)} falls through past end of verified slice`,
    };
  }

  return {
    ok: true,
    routineModifiesFpEnv: false,
    checkedInsns: insns.length,
  };
}

/**
 * Decodes raw machine code bytes with zerolang's fail-closed x86-64 or AArch64 decoder
 * and verifies both CFG closure and that no instruction modifies FP control state.
 */
export function checkBytesFpEnvNoWrite(
  arch: FpEnvCheckArch,
  bytes: readonly number[],
): FpEnvCheckResult {
  const decoded = arch === "linux-x86_64" ? decodeLeaf(bytes) : decodeArm64Leaf(bytes);
  if (!decoded.ok) {
    return {
      ok: false,
      code: "fp-env-decode-failed",
      offset: decoded.offset,
      message: `cannot discharge FP-env no-write: ${decoded.code}: ${decoded.message}`,
    };
  }
  return checkDecodedFpEnvNoWrite(arch, decoded.insns);
}
