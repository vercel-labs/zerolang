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

export const SYSCALL_BYTES_HEX: string = "0f 05";
export const SYSENTER_BYTES_HEX: string = "0f 34";

/** Where one run of executable bytes came from. */
export type ImageSpanKind = "envelope" | "authored" | "catalog" | "padding";

export type SyscallSpan = {
  span_id: string;
  kind: ImageSpanKind;
  /** File offset of the span's first byte. */
  file_offset: number;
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
  /** File offset of the `0f 05` or `0f 34` bytes. */
  file_offset: number;
  bytes_hex: string;
  encoding: "syscall" | "sysenter";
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
 * The first refused encoding is the refusal; every site found is reported either way.
 */
export function syscallPolicy(
  spans: readonly SyscallSpan[],
  arch: ArchDescriptor = DEFAULT_ARCH,
): SyscallPolicyResult {
  const sites: SyscallSite[] = [];
  let refusal: SyscallPolicyRefusal | null = null;

  const ordered: SyscallSpan[] = spans.slice();
  ordered.sort((a, b) => a.file_offset - b.file_offset);

  for (const span of ordered) {
    for (const pattern of arch.syscallPatterns) {
      for (const at of findOpcodePattern(span.bytes, pattern.bytes, pattern.stride)) {
        const allowed = pattern.auditable && allowsRawSyscall(span);
        sites.push({
          span_id: span.span_id,
          span_kind: span.kind,
          file_offset: span.file_offset + at,
          bytes_hex: pattern.bytesHex,
          encoding: pattern.encoding,
          allowed,
          side_effect_class: span.side_effect_class,
        });
        if (allowed === false && refusal === null) {
          const message = pattern.auditable
            ? "raw " + pattern.encoding + " at image offset " + String(span.file_offset + at) + " in " +
              describeSpan(span) + "; only the pinned envelope and an audited catalog " +
              "syscall primitive may issue one"
            : pattern.encoding + " at image offset " + String(span.file_offset + at) + " in " +
              describeSpan(span) + "; no zerolang image may contain it";
          refusal = {
            ok: false,
            code: "elf-syscall",
            message,
            offset: span.file_offset + at,
            bytesHex: pattern.bytesHex,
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
