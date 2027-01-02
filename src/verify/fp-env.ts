/**
 * Static `A-FPENV` no-write checker for x86-64 (`MXCSR` / x87 `FCW`) and AArch64 (`FPCR` / `FPSR`).
 *
 * Statically discharges the "routine does not modify floating-point rounding/FTZ/exception
 * control registers" sub-premise of `A-FPENV` (`fp_env_default_rne_unattested`), while
 * enforcing CFG closure so execution cannot jump into instruction immediates or unchecked
 * external code.
 *
 * Sound extensions:
 * - Closed EL0 `MSR` allowlist on AArch64: admits ONLY `MSR NZCV, Xt` (`S3_3_C4_C2_0`,
 *   Arm DDI 0487 C5.2.10 / C6.2.212), keeping `FPCR`, `FPSR`, `DIT`, `PSTATE`, and every
 *   unknown sysreg refused fail-closed.
 * - Compositional `verifiedCallees`: admits direct `call`/`jmp` targets independently attested
 *   not to modify FP control state.
 * - Closed-world read-only CFI (`jump-tables.ts`): admits `jmp_indirect` matched by a validated
 *   `CertifiedJumpTable` whose targets all land on decoded instruction starts inside the slice.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import type { DecodedInsn } from "../arch/insn.ts";
import { isAllowedArm64NzcvMsr } from "./arm64-dit-check.ts";
import { decodeArm64Leaf } from "./decode-arm64.ts";
import { decodeLeaf } from "./decode-x64.ts";
import type { CertifiedJumpTable } from "./jump-tables.ts";

export type FpEnvCheckArch = "linux-x86_64" | "linux-aarch64";

export type FpEnvCheckOptions = {
  /**
   * Optional set of external direct `call`/`jmp` target offsets (relative to slice byte 0)
   * already independently verified not to modify FP control state (`MXCSR`/`FCW`/`FPCR`/`FPSR`)
   * and to have closed CFGs.
   */
  readonly verifiedCallees?: ReadonlySet<number>;
  /**
   * Optional post-flow certified jump tables (`CertifiedJumpTable` from `jump-tables.ts`).
   * Admits matching `jmp_indirect` instructions (`jmp r64`/`jmp [mem]` on x86-64, `br xN` on
   * AArch64) whose targets all land on decoded instruction starts inside `insns`.
   */
  readonly certifiedJumpTables?: readonly CertifiedJumpTable[];
};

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
  "msrr",
  "sys",
  "sysl",
  "eret",
  "eretaa",
  "eretab",
]);

const ARM64_FORBIDDEN_CFG_OPS: ReadonlySet<string> = new Set([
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

const FP_CTRL_REG_NAMES: ReadonlySet<string> = new Set([
  "mxcsr",
  "fcw",
  "fpcr",
  "fpsr",
  "s3_3_c4_c4_0",
  "s3_3_c4_c4_1",
]);

function isArm64LinkReg(reg: string): boolean {
  const lower = reg.toLowerCase();
  return lower === "x30" || lower === "w30" || lower === "lr";
}

function validateFpEnvJumpTables(
  arch: FpEnvCheckArch,
  insns: readonly DecodedInsn[],
  offsetToIndex: ReadonlyMap<number, number>,
  tables: readonly CertifiedJumpTable[] | undefined,
): Set<number> | { readonly errorOffset: number; readonly message: string } {
  const certifiedOffsets = new Set<number>();
  if (tables === undefined || tables.length === 0) return certifiedOffsets;
  for (let t = 0; t < tables.length; t++) {
    const tbl = tables[t]!;
    if (certifiedOffsets.has(tbl.jmpOffset)) {
      return {
        errorOffset: tbl.jmpOffset,
        message: `duplicate certified jump table for indirect branch at 0x${tbl.jmpOffset.toString(16)}`,
      };
    }
    const jmpIdx = offsetToIndex.get(tbl.jmpOffset);
    if (jmpIdx === undefined || jmpIdx !== tbl.jmpIndex) {
      return {
        errorOffset: Number.isSafeInteger(tbl.jmpOffset) ? tbl.jmpOffset : 0,
        message: `certified jump table jmpOffset/jmpIndex mismatch at 0x${tbl.jmpOffset.toString(16)}`,
      };
    }
    const jmpInsn = insns[jmpIdx]!;
    if (jmpInsn.opClass !== "jmp_indirect") {
      return {
        errorOffset: jmpInsn.offset,
        message: `certified jump table at 0x${jmpInsn.offset.toString(16)} must bind a jmp_indirect instruction`,
      };
    }
    if (arch === "linux-aarch64" && jmpInsn.opName.toLowerCase() !== "br") {
      return {
        errorOffset: jmpInsn.offset,
        message: `certified jump table at 0x${jmpInsn.offset.toString(16)} must bind an AArch64 'br' instruction`,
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
        message: `certified jump table at 0x${jmpInsn.offset.toString(16)} has empty or inconsistent target table`,
      };
    }
    for (let k = 0; k < tbl.targetOffsets.length; k++) {
      const targetOff = tbl.targetOffsets[k]!;
      const targetIdx = offsetToIndex.get(targetOff);
      if (targetIdx === undefined || targetIdx !== tbl.targetIndices[k]) {
        return {
          errorOffset: jmpInsn.offset,
          message: `certified jump table target ${String(targetOff)} at 0x${jmpInsn.offset.toString(16)} lands mid-instruction or outside verified slice`,
        };
      }
    }
    certifiedOffsets.add(tbl.jmpOffset);
  }
  return certifiedOffsets;
}

/**
 * Checks a pre-decoded instruction stream for:
 * 1. Any instruction that writes FP control/status registers (`MXCSR`, `FCW`, `FPCR`, `FPSR`),
 *    keeping AArch64 `msr` refused outside the closed `NZCV`-only EL0 allowlist;
 * 2. Strict CFG closure: no uncertified indirect branches/calls, no branches/calls landing
 *    mid-instruction or outside the decoded slice (except direct `call`/`jmp` to attested
 *    `verifiedCallees`), and no fallthrough gaps or fallthrough past the end of the slice.
 */
export function checkDecodedFpEnvNoWrite(
  arch: FpEnvCheckArch,
  insns: readonly DecodedInsn[],
  options?: FpEnvCheckOptions,
): FpEnvCheckResult {
  if (insns.length === 0) {
    return {
      ok: false,
      code: "fp-env-empty-stream",
      offset: 0,
      message: "empty instruction stream cannot discharge FP-env no-write",
    };
  }

  // Pass 1: FP control/status register write check across all decoded instructions.
  const forbiddenOps = arch === "linux-x86_64" ? X64_FP_CTRL_WRITE_OPS : ARM64_FP_CTRL_WRITE_OPS;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const opLower = insn.opName.toLowerCase();
    if (forbiddenOps.has(opLower)) {
      if (arch === "linux-aarch64" && opLower === "msr" && isAllowedArm64NzcvMsr(insn)) {
        continue;
      }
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
  }

  // Pass 2: Validate instruction offsets/lengths and build offset -> index map.
  const offsetToIndex = new Map<number, number>();
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (!Number.isSafeInteger(insn.offset) || insn.offset < 0) {
      return {
        ok: false,
        code: "fp-env-unclosed-cfg",
        offset: Number.isSafeInteger(insn.offset) ? insn.offset : 0,
        message: `instruction '${insn.opName}' has invalid offset ${String(insn.offset)}`,
      };
    }
    if (!Number.isSafeInteger(insn.length) || insn.length <= 0) {
      return {
        ok: false,
        code: "fp-env-unclosed-cfg",
        offset: insn.offset,
        message: `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} has invalid length ${String(insn.length)}`,
      };
    }
    if (arch === "linux-aarch64" && (insn.offset % 4 !== 0 || insn.length !== 4)) {
      return {
        ok: false,
        code: "fp-env-unclosed-cfg",
        offset: insn.offset,
        message: `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} violates AArch64 4-byte alignment/length`,
      };
    }
    if (offsetToIndex.has(insn.offset)) {
      return {
        ok: false,
        code: "fp-env-unclosed-cfg",
        offset: insn.offset,
        message: `duplicate instruction offset 0x${insn.offset.toString(16)} in decoded stream`,
      };
    }
    offsetToIndex.set(insn.offset, i);
  }

  const certifiedJumpOffsets = validateFpEnvJumpTables(
    arch,
    insns,
    offsetToIndex,
    options?.certifiedJumpTables,
  );
  if (!(certifiedJumpOffsets instanceof Set)) {
    return {
      ok: false,
      code: "fp-env-unclosed-cfg",
      offset: certifiedJumpOffsets.errorOffset,
      message: certifiedJumpOffsets.message,
    };
  }

  const verifiedCallees = options?.verifiedCallees;

  // Pass 3: Strict CFG closure.
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const opLower = insn.opName.toLowerCase();
    const isCertifiedJumpTable = certifiedJumpOffsets.has(insn.offset);

    if (
      insn.opClass === "syscall" ||
      insn.opClass === "trap" ||
      (arch === "linux-aarch64" && !isCertifiedJumpTable && ARM64_FORBIDDEN_CFG_OPS.has(opLower))
    ) {
      return {
        ok: false,
        code: "fp-env-unclosed-cfg",
        offset: insn.offset,
        message: `control/exception instruction '${insn.opName}' at 0x${insn.offset.toString(16)} leaves routine boundary`,
      };
    }
    if (
      insn.opClass === "call_indirect" ||
      (insn.opClass === "jmp_indirect" && !isCertifiedJumpTable)
    ) {
      return {
        ok: false,
        code: "fp-env-unclosed-cfg",
        offset: insn.offset,
        message: `indirect control transfer '${insn.opName}' at 0x${insn.offset.toString(16)} escapes FP-env scan`,
      };
    }

    const isRet = insn.opClass === "ret" || insn.branchKind === "ret";
    if (arch === "linux-aarch64" && isRet && insn.srcReg !== null && !isArm64LinkReg(insn.srcReg)) {
      return {
        ok: false,
        code: "fp-env-unclosed-cfg",
        offset: insn.offset,
        message: `non-LR return '${insn.opName} ${insn.srcReg}' at 0x${insn.offset.toString(16)} escapes FP-env scan`,
      };
    }

    if (isCertifiedJumpTable) {
      continue;
    }

    if (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call") {
      const target = insn.branchTarget;
      const inSlice = target !== null && offsetToIndex.has(target);
      const isVerifiedCallee =
        (insn.branchKind === "call" || insn.branchKind === "jmp") &&
        target !== null &&
        verifiedCallees !== undefined &&
        verifiedCallees.has(target);
      if (!inSlice && !isVerifiedCallee) {
        return {
          ok: false,
          code: "fp-env-unclosed-cfg",
          offset: insn.offset,
          message: `${insn.branchKind} target ${String(insn.branchTarget)} at 0x${insn.offset.toString(16)} lands mid-instruction or outside verified slice`,
        };
      }
    }

    if (!isRet && insn.branchKind !== "jmp") {
      const fallthroughOffset = insn.offset + insn.length;
      if (!offsetToIndex.has(fallthroughOffset)) {
        return {
          ok: false,
          code: "fp-env-unclosed-cfg",
          offset: insn.offset,
          message: `instruction '${insn.opName}' at 0x${insn.offset.toString(16)} falls through into unscanned offset 0x${fallthroughOffset.toString(16)}`,
        };
      }
    }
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
  options?: FpEnvCheckOptions,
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
  return checkDecodedFpEnvNoWrite(arch, decoded.insns, options);
}
