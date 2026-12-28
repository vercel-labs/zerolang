/**
 * Static verifier for pinned startup envelopes (`P3.1` / `FB2-16`).
 *
 * Verifies every pinned startup envelope in `TEMPLATES` (or custom envelope bytes) against
 * explicit entry-handoff safety invariants:
 *   1. Fail-closed full decode via `decodeLeaf` (x86-64) or `decodeArm64Leaf` (AArch64).
 *   2. Zero indirect control transfers (`jmp_indirect`, `call_indirect`, AArch64 non-LR `ret`).
 *   3. Every internal `jmp`/`jcc` targets a decoded instruction start inside the envelope.
 *   4. Strictly ONE external `call`/`bl` handoff targeting the exact declared leaf offset
 *      (`expectedLeafRelativeOffset`).
 *   5. Every `syscall`/`svc` has a basic-block-local constant syscall number strictly inside
 *      the minimal envelope allowlist (`x86-64`: `{0=read, 1=write, 231=exit_group}`;
 *      `aarch64`: `{63=read, 64=write, 94=exit_group}`).
 *   6. Last instruction terminates via `exit_group` syscall or closed `jmp` (zero fallthrough).
 *
 * Plain erasable TypeScript for `scriptc --strict`.
 */
import { createHash } from "node:crypto";

import type { DecodedInsn } from "../arch/insn.ts";
import { templateEnvelope, TEMPLATES } from "../templates/templates.ts";
import { decodeArm64Leaf } from "./decode-arm64.ts";
import { decodeLeaf } from "./decode-x64.ts";

export type EnvelopeArch = "linux-x86_64" | "linux-aarch64";

export type EnvelopeVerifyInput = {
  readonly id: string;
  readonly arch: EnvelopeArch;
  readonly bytes: readonly number[];
  readonly expectedLeafRelativeOffset: number;
};

export type EnvelopeVerifyResult =
  | {
      readonly ok: true;
      readonly id: string;
      readonly arch: EnvelopeArch;
      readonly sha256: string;
      readonly execBytes: number;
      readonly insnCount: number;
      readonly callHandoffOffset: number;
      readonly syscallNumbers: readonly number[];
    }
  | {
      readonly ok: false;
      readonly id: string;
      readonly arch: EnvelopeArch;
      readonly sha256: string;
      readonly execBytes: number;
      readonly code:
        | "envelope-invalid-input"
        | "envelope-decode-failed"
        | "envelope-indirect-transfer"
        | "envelope-branch-out-of-bounds"
        | "envelope-handoff-mismatch"
        | "envelope-disallowed-syscall"
        | "envelope-unclosed-tail";
      readonly offset: number;
      readonly message: string;
    };

export type AllEnvelopesAuditReport = {
  readonly totalEnvelopes: number;
  readonly provedEnvelopes: number;
  readonly unprovedEnvelopes: number;
  readonly totalExecBytes: number;
  readonly provedExecBytes: number;
  readonly provedBytePct: number;
  readonly unprovedIds: readonly string[];
  readonly items: readonly EnvelopeVerifyResult[];
};

const X64_ALLOWED_ENVELOPE_SYSCALLS: ReadonlySet<number> = new Set([0, 1, 231]);
const ARM64_ALLOWED_ENVELOPE_SYSCALLS: ReadonlySet<number> = new Set([63, 64, 94]);

function sha256Bytes(bytes: readonly number[]): string {
  return "sha256:" + createHash("sha256").update(Uint8Array.from(bytes)).digest("hex");
}

function isSyscallNumReg(arch: EnvelopeArch, reg: string): boolean {
  if (arch === "linux-x86_64") {
    return reg === "rax" || reg === "eax" || reg === "ax" || reg === "al" || reg === "ah";
  }
  return reg === "x8" || reg === "w8";
}

function hasValidBytes(bytes: readonly number[]): boolean {
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i]!;
    if (!Number.isInteger(b) || b < 0 || b > 255) {
      return false;
    }
  }
  return true;
}

/**
 * Resolves a constant syscall number strictly within the current basic block
 * (stopping at any branch/call target label or control-transfer instruction so no
 * alternate path can bypass the immediate setup).
 */
function resolveLocalSyscallNr(
  arch: EnvelopeArch,
  insns: readonly DecodedInsn[],
  syscallIdx: number,
  branchTargets: ReadonlySet<number>,
): number | null {
  if (branchTargets.has(insns[syscallIdx]!.offset)) {
    return null;
  }
  for (let j = syscallIdx - 1; j >= 0; j--) {
    const cur = insns[j]!;
    if (cur.branchKind !== null || cur.opClass === "syscall" || cur.opClass === "ret") {
      return null;
    }
    if (arch === "linux-x86_64") {
      if (cur.dstReg === "rax" || cur.dstReg === "eax") {
        if (
          (cur.opName === "xor" || cur.opName === "sub") &&
          cur.srcReg === cur.dstReg &&
          cur.memAccess.length === 0 &&
          cur.immediate === null &&
          !cur.conditional
        ) {
          return 0;
        }
        if (
          cur.opClass === "mov" &&
          cur.opName === "mov" &&
          cur.srcReg === null &&
          cur.readsRegs.length === 0 &&
          !cur.conditional &&
          cur.memAccess.length === 0 &&
          cur.immediate !== null &&
          Number.isSafeInteger(cur.immediate) &&
          cur.immediate >= 0
        ) {
          return cur.immediate;
        }
        return null;
      }
      if (
        (cur.dstReg !== null && isSyscallNumReg(arch, cur.dstReg)) ||
        cur.writesRegs.some((r) => isSyscallNumReg(arch, r))
      ) {
        return null;
      }
    } else {
      if (cur.dstReg === "x8" || cur.dstReg === "w8") {
        if (
          cur.opClass === "mov" &&
          (cur.opName === "movz" || cur.opName === "mov") &&
          cur.srcReg === null &&
          cur.readsRegs.length === 0 &&
          !cur.conditional &&
          cur.memAccess.length === 0 &&
          cur.immediate !== null &&
          Number.isSafeInteger(cur.immediate) &&
          cur.immediate >= 0
        ) {
          return cur.immediate;
        }
        return null;
      }
      if (
        (cur.dstReg !== null && isSyscallNumReg(arch, cur.dstReg)) ||
        cur.writesRegs.some((r) => isSyscallNumReg(arch, r))
      ) {
        return null;
      }
    }
    if (branchTargets.has(cur.offset)) {
      return null;
    }
  }
  return null;
}

/**
 * Statically verifies a single startup envelope against entry-handoff and syscall safety invariants.
 */
export function verifyStartupEnvelope(input: EnvelopeVerifyInput): EnvelopeVerifyResult {
  const bytesOk = Array.isArray(input.bytes) && input.bytes.length > 0 && hasValidBytes(input.bytes);
  const digest = bytesOk ? sha256Bytes(input.bytes) : "sha256:" + "0".repeat(64);
  const execBytes = Array.isArray(input.bytes) ? input.bytes.length : 0;

  if (
    input.id.trim().length === 0 ||
    (input.arch !== "linux-x86_64" && input.arch !== "linux-aarch64") ||
    !bytesOk ||
    !Number.isSafeInteger(input.expectedLeafRelativeOffset) ||
    input.expectedLeafRelativeOffset < input.bytes.length ||
    (input.arch === "linux-aarch64" && input.expectedLeafRelativeOffset % 4 !== 0)
  ) {
    return {
      ok: false,
      id: input.id,
      arch: input.arch,
      sha256: digest,
      execBytes,
      code: "envelope-invalid-input",
      offset: 0,
      message: "invalid envelope id, arch, bytes, or expectedLeafRelativeOffset",
    };
  }

  const decoded = input.arch === "linux-x86_64" ? decodeLeaf(input.bytes) : decodeArm64Leaf(input.bytes);
  if (!decoded.ok || decoded.insns.length === 0) {
    return {
      ok: false,
      id: input.id,
      arch: input.arch,
      sha256: digest,
      execBytes,
      code: "envelope-decode-failed",
      offset: decoded.ok ? 0 : decoded.offset,
      message: decoded.ok ? "decoded instruction stream is empty" : `${decoded.code}: ${decoded.message}`,
    };
  }

  const insns = decoded.insns;
  const insnOffsets = new Set<number>();
  const branchTargets = new Set<number>();
  for (let i = 0; i < insns.length; i++) {
    insnOffsets.add(insns[i]!.offset);
  }
  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (
      (insn.branchKind === "jmp" || insn.branchKind === "jcc" || insn.branchKind === "call") &&
      insn.branchTarget !== null
    ) {
      branchTargets.add(insn.branchTarget);
    }
  }

  const allowedSyscalls =
    input.arch === "linux-x86_64" ? X64_ALLOWED_ENVELOPE_SYSCALLS : ARM64_ALLOWED_ENVELOPE_SYSCALLS;
  const exitGroupNr = input.arch === "linux-x86_64" ? 231 : 94;

  const externalCalls: Array<{ readonly offset: number; readonly target: number }> = [];
  const syscallNumbers: number[] = [];
  let lastSyscallNr: number | null = null;

  for (let i = 0; i < insns.length; i++) {
    const insn = insns[i]!;
    if (insn.opClass === "jmp_indirect" || insn.opClass === "call_indirect") {
      return {
        ok: false,
        id: input.id,
        arch: input.arch,
        sha256: digest,
        execBytes,
        code: "envelope-indirect-transfer",
        offset: insn.offset,
        message: `indirect control transfer '${insn.opName}' is forbidden in startup envelope`,
      };
    }
    if (insn.opClass === "ret" || insn.branchKind === "ret") {
      return {
        ok: false,
        id: input.id,
        arch: input.arch,
        sha256: digest,
        execBytes,
        code: "envelope-indirect-transfer",
        offset: insn.offset,
        message: `return instruction '${insn.opName}' is forbidden in _start startup envelope`,
      };
    }
    if (insn.branchKind === "jmp" || insn.branchKind === "jcc") {
      if (insn.branchTarget === null || !insnOffsets.has(insn.branchTarget)) {
        return {
          ok: false,
          id: input.id,
          arch: input.arch,
          sha256: digest,
          execBytes,
          code: "envelope-branch-out-of-bounds",
          offset: insn.offset,
          message: `${insn.branchKind} target ${String(insn.branchTarget)} escapes startup envelope`,
        };
      }
    }
    if (insn.branchKind === "call") {
      if (insn.branchTarget === null) {
        return {
          ok: false,
          id: input.id,
          arch: input.arch,
          sha256: digest,
          execBytes,
          code: "envelope-indirect-transfer",
          offset: insn.offset,
          message: "call with unknown target is forbidden in startup envelope",
        };
      }
      if (!insnOffsets.has(insn.branchTarget)) {
        externalCalls.push({ offset: insn.offset, target: insn.branchTarget });
      }
    }
    if (insn.opClass === "syscall") {
      const nr = resolveLocalSyscallNr(input.arch, insns, i, branchTargets);
      if (nr === null || !allowedSyscalls.has(nr)) {
        return {
          ok: false,
          id: input.id,
          arch: input.arch,
          sha256: digest,
          execBytes,
          code: "envelope-disallowed-syscall",
          offset: insn.offset,
          message: `disallowed or unresolved syscall nr=${String(nr)} at 0x${insn.offset.toString(16)}`,
        };
      }
      syscallNumbers.push(nr);
      if (i === insns.length - 1) {
        lastSyscallNr = nr;
      }
    }
  }

  if (externalCalls.length !== 1 || externalCalls[0]!.target !== input.expectedLeafRelativeOffset) {
    return {
      ok: false,
      id: input.id,
      arch: input.arch,
      sha256: digest,
      execBytes,
      code: "envelope-handoff-mismatch",
      offset: externalCalls[0]?.offset ?? 0,
      message: `expected exactly 1 external call to +0x${input.expectedLeafRelativeOffset.toString(16)}, found ${String(externalCalls.length)}`,
    };
  }

  const last = insns[insns.length - 1]!;
  if (!(last.opClass === "syscall" && lastSyscallNr === exitGroupNr) && last.branchKind !== "jmp") {
    return {
      ok: false,
      id: input.id,
      arch: input.arch,
      sha256: digest,
      execBytes,
      code: "envelope-unclosed-tail",
      offset: last.offset,
      message: `envelope tail '${last.opName}' must terminate via exit_group (${String(exitGroupNr)}) or closed jmp`,
    };
  }

  return {
    ok: true,
    id: input.id,
    arch: input.arch,
    sha256: digest,
    execBytes,
    insnCount: insns.length,
    callHandoffOffset: externalCalls[0]!.offset,
    syscallNumbers,
  };
}

/**
 * Audits every pinned startup envelope declared in `TEMPLATES`, honestly reporting
 * proved vs unproved envelopes and exact executable-byte coverage.
 */
export function verifyAllPinnedStartupEnvelopes(): AllEnvelopesAuditReport {
  const items: EnvelopeVerifyResult[] = [];
  const unprovedIds: string[] = [];
  let totalExecBytes = 0;
  let provedExecBytes = 0;
  let provedCount = 0;

  for (let i = 0; i < TEMPLATES.length; i++) {
    const t = TEMPLATES[i]!;
    const raw = templateEnvelope(t);
    if (raw === null || t.envelope_offset === null) continue;
    const bytes = Array.from(raw);
    const id = `${t.target}:${t.name}`;
    const res = verifyStartupEnvelope({
      id,
      arch: t.target,
      bytes,
      expectedLeafRelativeOffset: t.file_offset - t.envelope_offset,
    });
    items.push(res);
    totalExecBytes += bytes.length;
    if (res.ok) {
      provedCount += 1;
      provedExecBytes += bytes.length;
    } else {
      unprovedIds.push(id);
    }
  }

  const provedBytePct =
    totalExecBytes > 0 ? Math.round((provedExecBytes / totalExecBytes) * 10000) / 100 : 0;

  return {
    totalEnvelopes: items.length,
    provedEnvelopes: provedCount,
    unprovedEnvelopes: items.length - provedCount,
    totalExecBytes,
    provedExecBytes,
    provedBytePct,
    unprovedIds,
    items,
  };
}
