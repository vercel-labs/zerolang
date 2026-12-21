/**
 * The whole-image syscall policy for the ELF64 verifier.
 *
 * A zerolang image may issue the raw `syscall` encoding (`0f 05`) in exactly two places:
 * the pinned startup envelope, whose bytes are fixed by digest, and a catalog range whose
 * contract declares `verification_mode: audited_syscall_primitive` and a `syscall:*`
 * side-effect class. Anywhere else the encoding is refused, because nothing else in an
 * image is allowed to own the process boundary.
 *
 * `sysenter` (`0f 34`) is refused everywhere, envelope included: no zerolang image, and
 * no catalog bundle, is authored with it.
 *
 * The scan is byte-literal and fails closed. It does not decode first, so an immediate
 * that happens to hold `0f 05` is refused too, and a decoder bug cannot hide a syscall.
 */

import { DEFAULT_ARCH, type ArchDescriptor } from "../arch/descriptor.ts";
import { toHex } from "./bytes.ts";

export const SYSCALL_BYTES_HEX: string = "0f 05";
export const SYSENTER_BYTES_HEX: string = "0f 34";

/**
 * The exact Linux x86-64 syscalls issued by the pinned v1 startup envelopes (both `ET_EXEC`
 * and static PIE `ET_DYN`). Every site in those envelopes loads a constant syscall number
 * directly before `0f 05`: `read` (0), `write` (1), and `exit_group` (231).
 */
export const ENVELOPE_PROVED_SYSCALLS: readonly string[] = ["read", "write", "exit_group"];

/**
 * The bytes the scan compares, read from the two encodings above: `0f` opens both, and the
 * second byte tells `syscall` from the refused `sysenter`.
 */
const SYSCALL_FIRST: number = 0x0f;
const SYSCALL_SECOND: number = 0x05;
const SYSENTER_SECOND: number = 0x34;

/** Where one run of executable bytes came from. */
export type ImageSpanKind = "envelope" | "authored" | "catalog" | "padding";

export type SyscallSpan = {
  span_id: string;
  kind: ImageSpanKind;
  /** File offset of the span's first byte. */
  file_offset: number;
  /** Address the span's first byte is mapped at, so adjacency in the file is not adjacency in memory. */
  vaddr: number;
  bytes: readonly number[];
  /**
   * True only for a catalog range placed from a bundle whose contract mode is
   * `audited_syscall_primitive`. The envelope is audited by its pinned digest, not here.
   */
  audited: boolean;
  /** The declared `syscall:*` side-effect class of an audited catalog range. */
  side_effect_class: string | null;
};

export type SyscallSite = {
  span_id: string;
  span_kind: ImageSpanKind;
  /** File offset of the syscall instruction bytes. */
  file_offset: number;
  bytes_hex: string;
  encoding: "syscall" | "sysenter" | "svc" | "hvc" | "smc";
  allowed: boolean;
  side_effect_class: string | null;
};

export type SyscallPolicyOk = { ok: true; sites: SyscallSite[] };

export type SyscallPolicyRefusal = {
  ok: false;
  code: string;
  message: string;
  /** File offset of the first refused encoding. */
  offset: number;
  bytesHex: string;
  violatedInvariant: string;
  sites: SyscallSite[];
};

export type SyscallPolicyResult = SyscallPolicyOk | SyscallPolicyRefusal;

/**
 * Hook for evaluating a syscall policy across an image's verified executable spans.
 * `verifyElf` defaults to `syscallPolicy` and accepts a custom evaluator so callers and
 * later policy layers (such as derived seccomp-bpf) can inspect or tighten the same spans.
 */
export type SyscallPolicyEvaluator = (spans: readonly SyscallSpan[]) => SyscallPolicyResult;

/**
 * The raw `syscall` encoding is allowed in the pinned envelope and in an audited catalog
 * range that declares a syscall side effect. A catalog range with the audited mode but a
 * non-syscall side-effect class is not enough.
 */
export function allowsRawSyscall(span: SyscallSpan): boolean {
  if (span.kind === "envelope") {
    return true;
  }
  if (span.kind !== "catalog" || span.audited === false) {
    return false;
  }
  const declared = span.side_effect_class;
  return declared !== null && declared.startsWith("syscall:");
}

/** Every byte offset of a fixed byte pattern inside `bytes`, stepping by `stride`. */
export function findOpcodePattern(
  bytes: readonly number[],
  pattern: readonly number[],
  stride: number = 1,
): number[] {
  const found: number[] = [];
  const patLen = pattern.length;
  if (patLen === 0 || stride <= 0) {
    return found;
  }
  for (let i = 0; i + patLen <= bytes.length; i += stride) {
    let match = true;
    for (let j = 0; j < patLen; j++) {
      if ((bytes[i + j] as number) !== (pattern[j] as number)) {
        match = false;
        break;
      }
    }
    if (match) {
      found.push(i);
    }
  }
  return found;
}

/** Every byte offset of a two-byte opcode inside `bytes`. */
export function findOpcodePair(bytes: readonly number[], first: number, second: number): number[] {
  return findOpcodePattern(bytes, [first, second], 1);
}

/**
 * Applies the syscall policy across the executable spans of one image, in file order.
 * Adjacent spans are scanned as concatenated runs so a two-byte `0f 05` or `0f 34`
 * split across a range boundary cannot escape detection.
 * The first refused encoding is the refusal; every site found is reported either way.
 */
export function syscallPolicy(
  spans: readonly SyscallSpan[],
  arch: ArchDescriptor = DEFAULT_ARCH,
): SyscallPolicyResult {
  const sites: SyscallSite[] = [];
  let refusal: SyscallPolicyRefusal | null = null;

  const ordered: SyscallSpan[] = [];
  for (const span of spans) {
    if (span.bytes.length > 0) {
      ordered.push(span);
    }
  }
  ordered.sort((a, b) => a.file_offset - b.file_offset);

  // Partition sorted spans into maximal runs that are contiguous in the file and in
  // memory, and scan each run's concatenated bytes while tracking which span owns each
  // byte. Two ranges that touch in the file but sit in different load segments are not
  // adjacent when the image runs, so a pair split across them is not an encoding.
  let idx = 0;
  while (idx < ordered.length) {
    const firstSpan = ordered[idx] as SyscallSpan;
    const runStart = firstSpan.file_offset;
    const runBytes: number[] = [];
    const runOwners: SyscallSpan[] = [];
    let runEnd = runStart;
    let runEndVaddr = firstSpan.vaddr;

    while (idx < ordered.length) {
      const span = ordered[idx] as SyscallSpan;
      if (runBytes.length > 0 && (span.file_offset !== runEnd || span.vaddr !== runEndVaddr)) {
        break;
      }
      for (let b = 0; b < span.bytes.length; b++) {
        runBytes.push(span.bytes[b] as number);
        runOwners.push(span);
      }
      runEnd = span.file_offset + span.bytes.length;
      runEndVaddr = span.vaddr + span.bytes.length;
      idx++;
    }

    if (arch.id === "linux-aarch64") {
      const step = firstSpan.vaddr % 4 === 0 && runStart % 4 === 0 ? 4 : 1;
      for (let i = 0; i + 3 < runBytes.length; i += step) {
        const b0 = runBytes[i] as number;
        const b1 = runBytes[i + 1] as number;
        const b2 = runBytes[i + 2] as number;
        const b3 = runBytes[i + 3] as number;
        const word = (b0 | (b1 << 8) | (b2 << 16) | (b3 << 24)) >>> 0;
        const masked = (word & 0xffe0001f) >>> 0;
        if (masked !== 0xd4000001 && masked !== 0xd4000002 && masked !== 0xd4000003) {
          continue;
        }
        const firstOwner = runOwners[i] as SyscallSpan;
        const lastOwner = runOwners[i + 3] as SyscallSpan;
        const straddles =
          firstOwner !== (runOwners[i + 1] as SyscallSpan) ||
          firstOwner !== (runOwners[i + 2] as SyscallSpan) ||
          firstOwner !== lastOwner;
        const fileOffset = runStart + i;
        const hex = toHex([b0, b1, b2, b3]);
        const encoding: "svc" | "hvc" | "smc" =
          masked === 0xd4000001 ? "svc" : masked === 0xd4000002 ? "hvc" : "smc";
        const isSvcZero = word === 0xd4000001;
        const allowed = isSvcZero && straddles === false && allowsRawSyscall(firstOwner);
        sites.push({
          span_id: firstOwner.span_id,
          span_kind: firstOwner.kind,
          file_offset: fileOffset,
          bytes_hex: hex,
          encoding,
          allowed,
          side_effect_class: straddles ? null : firstOwner.side_effect_class,
        });
        if (allowed === false && refusal === null) {
          const where = straddles
            ? "straddling " + describeSpan(firstOwner) + " and " + describeSpan(lastOwner)
            : "in " + describeSpan(firstOwner);
          refusal = {
            ok: false,
            code: "elf-syscall",
            message:
              encoding === "svc"
                ? "raw svc at image offset " + String(fileOffset) + " " + where +
                  "; only the pinned envelope and an audited catalog syscall primitive may issue one"
                : encoding + " at image offset " + String(fileOffset) + " " + where +
                  "; no zerolang image may contain it",
            offset: fileOffset,
            bytesHex: hex,
            violatedInvariant: "syscall policy",
            sites,
          };
        }
      }
      continue;
    }

    for (let i = 0; i + 1 < runBytes.length; i++) {
      if ((runBytes[i] as number) !== SYSCALL_FIRST) {
        continue;
      }
      const second = runBytes[i + 1] as number;
      if (second !== SYSCALL_SECOND && second !== SYSENTER_SECOND) {
        continue;
      }
      const firstOwner = runOwners[i] as SyscallSpan;
      const secondOwner = runOwners[i + 1] as SyscallSpan;
      const straddles = firstOwner !== secondOwner;
      const fileOffset = runStart + i;

      if (second === SYSCALL_SECOND) {
        const allowed = straddles === false && allowsRawSyscall(firstOwner);
        sites.push({
          span_id: firstOwner.span_id,
          span_kind: firstOwner.kind,
          file_offset: fileOffset,
          bytes_hex: SYSCALL_BYTES_HEX,
          encoding: "syscall",
          allowed,
          side_effect_class: straddles ? null : firstOwner.side_effect_class,
        });
        if (allowed === false && refusal === null) {
          const where = straddles
            ? "straddling " + describeSpan(firstOwner) + " and " + describeSpan(secondOwner)
            : "in " + describeSpan(firstOwner);
          refusal = {
            ok: false,
            code: "elf-syscall",
            message:
              "raw syscall at image offset " + String(fileOffset) + " " + where +
              "; only the pinned envelope and an audited catalog syscall primitive may issue one",
            offset: fileOffset,
            bytesHex: SYSCALL_BYTES_HEX,
            violatedInvariant: "syscall policy",
            sites,
          };
        }
      } else {
        sites.push({
          span_id: firstOwner.span_id,
          span_kind: firstOwner.kind,
          file_offset: fileOffset,
          bytes_hex: SYSENTER_BYTES_HEX,
          encoding: "sysenter",
          allowed: false,
          side_effect_class: straddles ? null : firstOwner.side_effect_class,
        });
        if (refusal === null) {
          const where = straddles
            ? "straddling " + describeSpan(firstOwner) + " and " + describeSpan(secondOwner)
            : "in " + describeSpan(firstOwner);
          refusal = {
            ok: false,
            code: "elf-syscall",
            message:
              "sysenter at image offset " + String(fileOffset) + " " + where +
              "; no zerolang image may contain it",
            offset: fileOffset,
            bytesHex: SYSENTER_BYTES_HEX,
            violatedInvariant: "syscall policy",
            sites,
          };
        }
      }
    }
  }

  if (refusal !== null) {
    return { ...refusal, sites };
  }
  return { ok: true, sites };
}

function describeSpan(span: SyscallSpan): string {
  return span.kind + " " + span.span_id;
}

/**
 * Closed allowlist of single Linux syscall names that `deriveAllowedSyscalls` may emit from
 * an audited catalog bundle's `syscall:<name>` side-effect class. Process-creation, tracing,
 * and arbitrary comma-separated names are intentionally excluded.
 */
const SAFE_DERIVED_SYSCALLS: readonly string[] = [
  "read",
  "write",
  "readv",
  "writev",
  "close",
  "fstat",
  "lseek",
  "pread64",
  "mmap",
  "mprotect",
  "munmap",
  "mremap",
  "brk",
  "ioctl",
  "pipe2",
  "statx",
  "clock_gettime",
  "futex",
  "prctl",
  "seccomp",
  "exit",
  "exit_group",
  "rt_sigreturn",
];

function isSafeDerivedSyscall(name: string): boolean {
  for (let i = 0; i < SAFE_DERIVED_SYSCALLS.length; i++) {
    if (SAFE_DERIVED_SYSCALLS[i] === name) return true;
  }
  return false;
}

/**
 * Derives the exact Linux syscall allowlist required by an ELF64 image's verified
 * executable spans: the pinned startup envelope's syscalls plus each audited catalog
 * syscall primitive's declared `syscall:*` side-effect class from the closed allowlist.
 */
export function deriveAllowedSyscalls(sites: readonly SyscallSite[]): string[] {
  const out: string[] = [];
  const push = (name: string): void => {
    if (isSafeDerivedSyscall(name) && out.indexOf(name) < 0) out.push(name);
  };
  for (let i = 0; i < sites.length; i++) {
    const site = sites[i]!;
    if (!site.allowed) continue;
    if (site.span_kind === "envelope") {
      for (let j = 0; j < ENVELOPE_PROVED_SYSCALLS.length; j++) {
        push(ENVELOPE_PROVED_SYSCALLS[j] as string);
      }
      push("rt_sigreturn");
      continue;
    }
    const cls = site.side_effect_class;
    if (cls === "syscall:read") push("read");
    else if (cls === "syscall:write") push("write");
    else if (cls === "syscall:exit") {
      push("exit");
      push("exit_group");
    } else if (cls === "syscall:mmap_rw") {
      push("mmap");
      push("munmap");
      push("mprotect");
    } else if (cls === "syscall:mprotect") {
      push("mprotect");
    } else if (cls === "syscall:seccomp") {
      push("prctl");
      push("seccomp");
    } else if (cls === "syscall:futex") push("futex");
    else if (cls !== null && cls.startsWith("syscall:")) {
      const bare = cls.slice("syscall:".length);
      if (isSafeDerivedSyscall(bare)) push(bare);
    }
  }
  push("rt_sigreturn");
  return out;
}
