/**
 * Independent specification-derived second verifier (`checker2_spec`, `P2.1` / `A2-05`, `FB2-19`).
 *
 * Independence invariant:
 * - Reconstructs leaf safety strictly from raw machine-code bytes using the secondary
 *   oracle decoders (`oracle-x64.ts`, `oracle-arm64.ts`).
 * - Imports ZERO code from primary decoders (`decode-x64.ts`, `decode-arm64.ts`),
 *   primary cross-checkers (`cross-check*.ts`), or primary verifier modules (`verify/index.ts`).
 * - Emits a `SingleCheckerVerdict` (`runtime: "independent_spec"`) directly consumable by
 *   `arbitrateKernelCheckedVerdicts` in `checker-arbiter.ts`.
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import type { SingleCheckerVerdict } from "./checker-arbiter.ts";
import { decodeArm64WithOracle } from "./oracle-arm64.ts";
import { decodeWithOracle, type OracleInsn } from "./oracle-x64.ts";

export const SPEC_SECOND_CHECKER_ID = "zerolang-spec-second-checker-v1";

export type SecondCheckerArch = "linux-x86_64" | "linux-aarch64";

export type SpecSecondCheckInput = {
  readonly arch: SecondCheckerArch;
  readonly bytes: readonly number[];
  readonly statement_id: string;
};

export type SpecSecondCheckResult = {
  readonly verdict: SingleCheckerVerdict;
  readonly insnCount: number;
  readonly reason: string | null;
};

const X64_BRANCH_MNEMONICS: ReadonlySet<string> = new Set([
  "jmp",
  "jo", "jno", "jb", "jae", "je", "jne", "jbe", "ja",
  "js", "jns", "jp", "jnp", "jl", "jge", "jle", "jg",
  "jc", "jnc", "jz", "jnz", "jna", "jnae", "jnb", "jnbe",
  "jpe", "jpo", "jnge", "jnl", "jng", "jnle",
]);

const X64_ALLOWED_MNEMONICS: ReadonlySet<string> = new Set([
  "nop", "ret", "lea",
  "mov", "movabs", "movzx", "movsx", "movsxd", "xchg",
  "add", "adc", "sub", "sbb", "and", "or", "xor", "cmp", "test",
  "inc", "dec", "neg", "not",
  "imul", "mul", "div", "idiv",
  "cdq", "cqo", "cwde", "cdqe",
  "shl", "sal", "shr", "sar", "rol", "ror", "shld", "shrd",
  "bt", "bts", "btr", "btc", "bsf", "bsr", "tzcnt", "lzcnt", "popcnt", "bswap",
  "cmovo", "cmovno", "cmovb", "cmovae", "cmove", "cmovne", "cmovbe", "cmova",
  "cmovs", "cmovns", "cmovp", "cmovnp", "cmovl", "cmovge", "cmovle", "cmovg",
  "cmovz", "cmovnz", "cmovc", "cmovnc",
  "seto", "setno", "setb", "setae", "sete", "setne", "setbe", "seta",
  "sets", "setns", "setp", "setnp", "setl", "setge", "setle", "setg",
  "setz", "setnz", "setc", "setnc",
  ...X64_BRANCH_MNEMONICS,
]);

const ARM64_BRANCH_MNEMONICS: ReadonlySet<string> = new Set([
  "b",
  "b.eq", "b.ne", "b.cs", "b.hs", "b.cc", "b.lo", "b.mi", "b.pl",
  "b.vs", "b.vc", "b.hi", "b.ls", "b.ge", "b.lt", "b.gt", "b.le", "b.al", "b.nv",
  "cbz", "cbnz", "tbz", "tbnz",
]);

const ARM64_ALLOWED_MNEMONICS: ReadonlySet<string> = new Set([
  "nop", "ret",
  "mov", "movz", "movn", "movk", "mvn",
  "add", "adds", "sub", "subs", "adc", "adcs", "sbc", "sbcs", "neg", "negs", "ngc", "ngcs",
  "and", "ands", "orr", "orn", "eor", "eon", "bic", "bics", "tst", "cmp", "cmn",
  "lsl", "lsr", "asr", "ror", "extr",
  "sbfm", "ubfm", "bfm", "sbfx", "ubfx", "sbfiz", "ubfiz", "bfxil", "bfi",
  "sxtb", "sxth", "sxtw", "uxtb", "uxth",
  "mul", "madd", "msub", "mneg", "smull", "umull", "smaddl", "umaddl", "smsubl", "umsubl", "smulh", "umulh",
  "sdiv", "udiv",
  "clz", "cls", "rbit", "rev", "rev16", "rev32",
  "csel", "csinc", "csinv", "csneg", "cset", "csetm", "cinc", "cinv", "cneg",
  "ccmp", "ccmn",
  ...ARM64_BRANCH_MNEMONICS,
]);

const ARM64_FORBIDDEN_DST_REGS: ReadonlySet<string> = new Set([
  "x18", "w18", "x30", "w30", "lr", "sp", "wsp",
]);

function sha256Bytes(bytes: readonly number[]): string {
  return createHash("sha256").update(Uint8Array.from(bytes)).digest("hex");
}

function reject(
  statementId: string,
  imageSha256: string,
  code: string,
  reason: string,
  insnCount: number = 0,
): SpecSecondCheckResult {
  return {
    verdict: {
      checker_id: SPEC_SECOND_CHECKER_ID,
      runtime: "independent_spec",
      accepted: false,
      statement_id: statementId,
      image_sha256: imageSha256,
      code,
    },
    insnCount,
    reason,
  };
}

function parseHexTarget(text: string): number | null {
  const s = text.trim();
  const m = /^(-?)0x([0-9a-fA-F]+)$/.exec(s);
  if (m !== null) {
    const val = Number.parseInt(m[2]!, 16);
    if (!Number.isSafeInteger(val)) return null;
    return m[1] === "-" ? -val : val;
  }
  const d = /^(-?\d+)$/.exec(s);
  if (d !== null) {
    const val = Number.parseInt(d[1]!, 10);
    return Number.isSafeInteger(val) ? val : null;
  }
  return null;
}

function verifyContiguousCoverage(insns: readonly OracleInsn[], totalBytes: number): string | null {
  if (insns.length === 0) return "decoded instruction stream is empty";
  let cur = 0;
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (insn.offset !== cur || insn.length <= 0) {
      return `discontinuous decode at index ${String(i)}: expected offset ${String(cur)}, got ${String(insn.offset)} (len ${String(insn.length)})`;
    }
    cur += insn.length;
  }
  if (cur !== totalBytes) {
    return `decoded byte span ${String(cur)} does not match input length ${String(totalBytes)}`;
  }
  return null;
}

function checkX64OracleStream(
  insns: readonly OracleInsn[],
  statementId: string,
  imageSha256: string,
): SpecSecondCheckResult {
  const offsets = new Set<number>();
  for (let i = 0; i < insns.length; i++) offsets.add(insns[i]!.offset);

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const mnem = insn.mnemonic.trim().toLowerCase();
    const ops = insn.operands.trim().toLowerCase();
    if (!X64_ALLOWED_MNEMONICS.has(mnem)) {
      return reject(
        statementId,
        imageSha256,
        "spec2-disallowed-mnemonic",
        `x86-64 mnemonic '${mnem}' at 0x${insn.offset.toString(16)} is outside scalar leaf policy`,
        insns.length,
      );
    }
    if (mnem === "ret" && ops.length > 0) {
      return reject(
        statementId,
        imageSha256,
        "spec2-disallowed-ret",
        `x86-64 '${mnem} ${ops}' with immediate operand is forbidden`,
        insns.length,
      );
    }
    if (mnem === "lea") {
      if (/\[(?:[^[\]]*\b)?rip(?:\b|[+-]?0x|[+-]\d|\])/.test(ops)) {
        return reject(
          statementId,
          imageSha256,
          "spec2-rip-relative-lea",
          `RIP-relative lea at 0x${insn.offset.toString(16)} is forbidden in scalar leaf policy`,
          insns.length,
        );
      }
    } else if (ops.includes("[") || ops.includes("ptr")) {
      return reject(
        statementId,
        imageSha256,
        "spec2-memory-operand-forbidden",
        `memory operand in '${mnem} ${ops}' at 0x${insn.offset.toString(16)} is forbidden in scalar leaf policy`,
        insns.length,
      );
    }
    if (/\b(?:fs|gs|cs|ds|es|ss):/.test(ops)) {
      return reject(
        statementId,
        imageSha256,
        "spec2-segment-override-forbidden",
        `segment override at 0x${insn.offset.toString(16)} is forbidden`,
        insns.length,
      );
    }
    if (X64_BRANCH_MNEMONICS.has(mnem)) {
      const target = parseHexTarget(ops);
      if (target === null || !offsets.has(target)) {
        return reject(
          statementId,
          imageSha256,
          "spec2-bad-branch-target",
          `branch '${mnem} ${ops}' at 0x${insn.offset.toString(16)} does not target an instruction boundary`,
          insns.length,
        );
      }
      if (mnem === "jmp" && target === insn.offset) {
        return reject(
          statementId,
          imageSha256,
          "spec2-self-infinite-loop",
          `unconditional self-loop at 0x${insn.offset.toString(16)} is forbidden`,
          insns.length,
        );
      }
    }
  }

  const last = insns[insns.length - 1]!;
  const lastMnem = last.mnemonic.trim().toLowerCase();
  if (lastMnem !== "ret" && lastMnem !== "jmp") {
    return reject(
      statementId,
      imageSha256,
      "spec2-unclosed-cfg",
      `final x86-64 instruction '${lastMnem}' at 0x${last.offset.toString(16)} falls through past slice end`,
      insns.length,
    );
  }

  return {
    verdict: {
      checker_id: SPEC_SECOND_CHECKER_ID,
      runtime: "independent_spec",
      accepted: true,
      statement_id: statementId,
      image_sha256: imageSha256,
      code: "ok",
    },
    insnCount: insns.length,
    reason: null,
  };
}

function checkArm64OracleStream(
  insns: readonly OracleInsn[],
  statementId: string,
  imageSha256: string,
): SpecSecondCheckResult {
  const offsets = new Set<number>();
  for (let i = 0; i < insns.length; i++) offsets.add(insns[i]!.offset);

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    const mnem = insn.mnemonic.trim().toLowerCase();
    const ops = insn.operands.trim().toLowerCase();
    if (!ARM64_ALLOWED_MNEMONICS.has(mnem)) {
      return reject(
        statementId,
        imageSha256,
        "spec2-disallowed-mnemonic",
        `AArch64 mnemonic '${mnem}' at 0x${insn.offset.toString(16)} is outside scalar leaf policy`,
        insns.length,
      );
    }
    if (ops.includes("[")) {
      return reject(
        statementId,
        imageSha256,
        "spec2-memory-operand-forbidden",
        `memory operand in '${mnem} ${ops}' at 0x${insn.offset.toString(16)} is forbidden in scalar leaf policy`,
        insns.length,
      );
    }
    if (mnem === "ret" && ops.length > 0 && ops !== "x30") {
      return reject(
        statementId,
        imageSha256,
        "spec2-disallowed-ret",
        `AArch64 'ret ${ops}' at 0x${insn.offset.toString(16)} must return via x30`,
        insns.length,
      );
    }
    if (ARM64_BRANCH_MNEMONICS.has(mnem)) {
      const parts = ops.split(",");
      const lastPart = parts[parts.length - 1]!.trim();
      const target = parseHexTarget(lastPart);
      if (target === null || !offsets.has(target)) {
        return reject(
          statementId,
          imageSha256,
          "spec2-bad-branch-target",
          `AArch64 branch '${mnem} ${ops}' at 0x${insn.offset.toString(16)} does not target an instruction boundary`,
          insns.length,
        );
      }
      if (mnem === "b" && target === insn.offset) {
        return reject(
          statementId,
          imageSha256,
          "spec2-self-infinite-loop",
          `unconditional self-loop at 0x${insn.offset.toString(16)} is forbidden`,
          insns.length,
        );
      }
    } else if (mnem !== "nop" && mnem !== "ret" && mnem !== "cmp" && mnem !== "cmn" && mnem !== "tst" && mnem !== "ccmp" && mnem !== "ccmn") {
      // Destination operand is the first comma-separated operand in AArch64 scalar instructions.
      const firstOp = ops.split(",")[0]!.trim();
      if (ARM64_FORBIDDEN_DST_REGS.has(firstOp)) {
        return reject(
          statementId,
          imageSha256,
          "spec2-forbidden-reg-write",
          `AArch64 write to forbidden register '${firstOp}' at 0x${insn.offset.toString(16)}`,
          insns.length,
        );
      }
    }
  }

  const last = insns[insns.length - 1]!;
  const lastMnem = last.mnemonic.trim().toLowerCase();
  if (lastMnem !== "ret" && lastMnem !== "b") {
    return reject(
      statementId,
      imageSha256,
      "spec2-unclosed-cfg",
      `final AArch64 instruction '${lastMnem}' at 0x${last.offset.toString(16)} falls through past slice end`,
      insns.length,
    );
  }

  return {
    verdict: {
      checker_id: SPEC_SECOND_CHECKER_ID,
      runtime: "independent_spec",
      accepted: true,
      statement_id: statementId,
      image_sha256: imageSha256,
      code: "ok",
    },
    insnCount: insns.length,
    reason: null,
  };
}

/**
 * Independently verifies raw leaf bytes from scratch using only the secondary oracle
 * decoder (`oracle-x64.ts` or `oracle-arm64.ts`) and returns a `SingleCheckerVerdict`
 * suitable for `arbitrateKernelCheckedVerdicts`.
 */
export function runSpecSecondChecker(input: SpecSecondCheckInput): SpecSecondCheckResult {
  if (input.bytes.length === 0) {
    return reject(input.statement_id, sha256Bytes([]), "spec2-empty-input", "empty byte stream");
  }
  for (let i = 0; i < input.bytes.length; i++) {
    const b = input.bytes[i]!;
    if (!Number.isInteger(b) || b < 0 || b > 255) {
      return reject(input.statement_id, "0".repeat(64), "spec2-invalid-byte", `invalid byte at index ${String(i)}`);
    }
  }
  const imageSha256 = sha256Bytes(input.bytes);
  if (input.arch === "linux-aarch64" && (input.bytes.length & 3) !== 0) {
    return reject(input.statement_id, imageSha256, "spec2-unaligned-arm64", "AArch64 stream not 4-byte aligned");
  }

  const decoded =
    input.arch === "linux-x86_64"
      ? decodeWithOracle(input.bytes)
      : decodeArm64WithOracle(input.bytes);
  if (!decoded.ok) {
    return reject(
      input.statement_id,
      imageSha256,
      "spec2-oracle-decode-failed",
      `oracle decode failed at 0x${decoded.offset.toString(16)}: ${decoded.message}`,
    );
  }
  const covErr = verifyContiguousCoverage(decoded.insns, input.bytes.length);
  if (covErr !== null) {
    return reject(input.statement_id, imageSha256, "spec2-non-contiguous-decode", covErr);
  }
  return input.arch === "linux-x86_64"
    ? checkX64OracleStream(decoded.insns, input.statement_id, imageSha256)
    : checkArm64OracleStream(decoded.insns, input.statement_id, imageSha256);
}
