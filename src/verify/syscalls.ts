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

export const SYSCALL_BYTES_HEX: string = "0f 05";
export const SYSENTER_BYTES_HEX: string = "0f 34";

/**
 * The exact Linux x86-64 syscalls issued by the pinned v1 startup envelopes (both `ET_EXEC`
 * and static PIE `ET_DYN`). Every site in those envelopes loads a constant syscall number
 * directly before `0f 05`: `read` (0), `write` (1), and `exit_group` (231).
 */
export const ENVELOPE_PROVED_SYSCALLS: readonly string[] = ["read", "write", "exit_group"];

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

/** Every byte offset of a two-byte opcode inside `bytes`. */
export function findOpcodePair(bytes: readonly number[], first: number, second: number): number[] {
  const found: number[] = [];
  for (let i = 0; i + 1 < bytes.length; i++) {
    if ((bytes[i] as number) === first && (bytes[i + 1] as number) === second) {
      found.push(i);
    }
  }
  return found;
}

/**
 * Applies the syscall policy across the executable spans of one image, in file order.
 * The first refused encoding is the refusal; every site found is reported either way.
 */
export function syscallPolicy(spans: readonly SyscallSpan[]): SyscallPolicyResult {
  const sites: SyscallSite[] = [];
  let refusal: SyscallPolicyRefusal | null = null;

  const ordered: SyscallSpan[] = spans.slice();
  ordered.sort((a, b) => a.file_offset - b.file_offset);

  for (const span of ordered) {
    for (const at of findOpcodePair(span.bytes, SYSCALL_FIRST, SYSCALL_SECOND)) {
      const allowed = allowsRawSyscall(span);
      sites.push({
        span_id: span.span_id,
        span_kind: span.kind,
        file_offset: span.file_offset + at,
        bytes_hex: SYSCALL_BYTES_HEX,
        encoding: "syscall",
        allowed,
        side_effect_class: span.side_effect_class,
      });
      if (allowed === false && refusal === null) {
        refusal = {
          ok: false,
          code: "elf-syscall",
          message:
            "raw syscall at image offset " + String(span.file_offset + at) + " in " +
            describeSpan(span) + "; only the pinned envelope and an audited catalog " +
            "syscall primitive may issue one",
          offset: span.file_offset + at,
          bytesHex: SYSCALL_BYTES_HEX,
          violatedInvariant: "syscall policy",
          sites,
        };
      }
    }
    for (const at of findOpcodePair(span.bytes, SYSCALL_FIRST, SYSENTER_SECOND)) {
      sites.push({
        span_id: span.span_id,
        span_kind: span.kind,
        file_offset: span.file_offset + at,
        bytes_hex: SYSENTER_BYTES_HEX,
        encoding: "sysenter",
        allowed: false,
        side_effect_class: span.side_effect_class,
      });
      if (refusal === null) {
        refusal = {
          ok: false,
          code: "elf-syscall",
          message:
            "sysenter at image offset " + String(span.file_offset + at) + " in " +
            describeSpan(span) + "; no zerolang image may contain it",
          offset: span.file_offset + at,
          bytesHex: SYSENTER_BYTES_HEX,
          violatedInvariant: "syscall policy",
          sites,
        };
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
