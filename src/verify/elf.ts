/**
 * The whole-image ELF64 verifier.
 *
 * It reads an image's own bytes: the ELF header, the program headers, and the bytes of
 * every segment. It never shells out to `readelf`, never trusts a section name, and never
 * repairs what it reads. The policy it enforces is `docs/artifact-contract.md` §2:
 *
 *   - ELF64 little-endian x86_64, `ET_EXEC` or static PIE `ET_DYN`, with no interpreter,
 *     no dynamic section, and no relocations;
 *   - every `PT_LOAD` segment strictly `W^X`, readable, and page-aligned;
 *   - a non-executable `PT_GNU_STACK`;
 *   - `e_entry` at the pinned startup envelope, whose bytes are hashed and checked by SHA-256;
 *   - every executable byte covered by the envelope, an authored range, a catalog range,
 *     or `0xCC` padding, with no inline data in an executable segment;
 *   - a raw `syscall` only in the envelope or an audited catalog syscall primitive.
 *
 * Every check runs on numbers taken from the image, and every number is bounds-checked
 * before it is used. A malformed header is a refusal, never an exception.
 *
 * This module reads bytes only. It does not write an ELF file, build one from a
 * description, or assemble anything.
 */
import { createHash } from "node:crypto";

import {
  AARCH64_ARCH,
  DEFAULT_ARCH,
  X86_64_ARCH,
  firstNonTrapOffset,
  trapByteAt,
  type ArchDescriptor,
} from "../arch/descriptor.ts";
import { decodeForArch } from "../arch/dispatch.ts";
import { toHex } from "./bytes.ts";
import { auditedSyscallPrimitives, type AuditedSyscallEntry } from "../catalog/place.ts";
import {
  ENVELOPE_PROVED_SYSCALLS,
  syscallPolicy,
  type ImageSpanKind,
  type SyscallPolicyEvaluator,
  type SyscallPolicyResult,
  type SyscallSite,
  type SyscallSpan,
} from "./syscalls.ts";

export {
  ENVELOPE_PROVED_SYSCALLS,
  type SyscallPolicyEvaluator,
  type SyscallPolicyResult,
  type SyscallSite,
  type SyscallSpan,
};

export const IMAGE_BASE: number = X86_64_ARCH.imageBase;
export const PAGE_BYTES: number = X86_64_ARCH.pageBytes;
export const MAX_IMAGE_BYTES: number = 1048576;

/** Every image is entered here, at the first byte of the pinned envelope. */
export const ENVELOPE_VA: number = X86_64_ARCH.envelopeVa;

/**
 * The v1 startup envelope, hand-authored machine code.
 *
 * It reads up to 4096 bytes from stdin into `0x402000`, calls the leaf at `0x401100` with
 * `rdi` = buffer and `rsi` = the byte count, prints `rax` as a signed decimal followed by
 * a newline, and exits through `exit_group(0)`. The digits are written downward from
 * `0x403800`, inside the read-write segment.
 */
export const ENVELOPE_HEX: string = X86_64_ARCH.envelopeHex;

export const ENVELOPE_SHA256: string = X86_64_ARCH.envelopeSha256;

/** Where the envelope calls the leaf. The envelope's `call rel32` is pinned to it. */
export const LEAF_VA: number = X86_64_ARCH.leafVa;

/** Image-relative entry address of the pinned static PIE (`ET_DYN`) startup envelope. */
export const PIE_ENVELOPE_VA: number = 0x1000;

/** Image-relative address where the static PIE envelope calls `leaf_main`. */
export const PIE_LEAF_VA: number = 0x1100;

/**
 * The v1 static PIE startup envelope, hand-authored position-independent machine code.
 *
 * Every buffer address is RIP-relative (`lea reg, [rip + disp32]`) and the leaf call is
 * relative (`call rel32`), so the image runs at any load base chosen by the kernel without
 * relocations. It reads up to 4096 bytes from stdin into `envelope + 0x1000` (`0x2000`),
 * calls the leaf at `envelope + 0x100` (`0x1100`) with `rdi` = buffer and `rsi` = byte count,
 * formats `rax` as a signed decimal downward from `envelope + 0x2800` (`0x3800`), writes it
 * to stdout, and exits through `exit_group(0)`.
 */
export const PIE_ENVELOPE_HEX: string =
  "31c0" +
  "31ff" +
  "488d35f50f0000" +
  "ba00100000" +
  "0f05" +
  "4889c6" +
  "4885c0" +
  "7902" +
  "31f6" +
  "488d3ddd0f0000" +
  "e8d8000000" +
  "4889c3" +
  "4531c0" +
  "4885db" +
  "7909" +
  "48f7db" +
  "41b801000000" +
  "488d3dbd270000" +
  "c6070a" +
  "4989fa" +
  "41b90a000000" +
  "4889d8" +
  "31d2" +
  "49f7f1" +
  "80c230" +
  "48ffcf" +
  "8817" +
  "4889c3" +
  "4885db" +
  "75e8" +
  "4585c0" +
  "7406" +
  "48ffcf" +
  "c6072d" +
  "4889fe" +
  "4c89d2" +
  "4829fa" +
  "48ffc2" +
  "bf01000000" +
  "b801000000" +
  "0f05" +
  "31ff" +
  "b8e7000000" +
  "0f05";

export const PIE_ENVELOPE_SHA256: string =
  "sha256:01c35801f39129af106085f2ad2340621e7f78ba070e221ddf9e021ac34d018e";

/** Sentinel recorded on raw-range project receipts that carry no ELF64 startup envelope. */
export const NONE_ENVELOPE_DIGEST: string = "none:unpinned";

const ELF_HEADER_BYTES: number = 64;
const PROGRAM_HEADER_BYTES: number = 56;
const SECTION_HEADER_BYTES: number = 64;
const MAX_PROGRAM_HEADERS: number = 64;
const MAX_SECTION_HEADERS: number = 256;

const ET_EXEC: number = 2;
const ET_DYN: number = 3;

const PT_LOAD: number = 1;
const PT_DYNAMIC: number = 2;
const PT_INTERP: number = 3;
const PT_NOTE: number = 4;
const PT_PHDR: number = 6;
const PT_TLS: number = 7;
const PT_GNU_STACK: number = 0x6474e551;
const PT_GNU_RELRO: number = 0x6474e552;
const PT_GNU_PROPERTY: number = 0x6474e553;

const PF_X: number = 1;
const PF_W: number = 2;
const PF_R: number = 4;

const SHT_RELA: number = 4;
const SHT_DYNAMIC: number = 6;
const SHT_NOBITS: number = 8;
const SHT_REL: number = 9;

/** One model-authored range the project declares inside the executable segment. */
export type AuthoredRange = {
  range_id: string;
  file_offset: number;
  capacity: number;
  used_length: number;
  allowed_edges: readonly number[];
};

/** One catalog bundle placed into the executable segment. */
export type CatalogRange = {
  range_id: string;
  file_offset: number;
  capacity: number;
  used_length: number;
  /** The bundle contract's `verification_mode`. */
  verification_mode: string;
  /** The bundle contract's `memory.side_effect_class`. */
  side_effect_class: string;
};

export type ElfLayout = "envelope" | "standalone";

export type ElfVerifyOptions = {
  ranges?: readonly AuthoredRange[];
  catalog?: readonly CatalogRange[];
  /**
   * `envelope` (default) requires the pinned v1 startup envelope (`ENVELOPE_VA` for `ET_EXEC`,
   * `PIE_ENVELOPE_VA` for static PIE `ET_DYN`) and `e_entry` at that envelope. `standalone`
   * allows whole programs without that envelope; `e_entry` must then land at offset 0 of a
   * declared authored or catalog range.
   */
  layout?: ElfLayout;
  /**
   * Optional syscall policy evaluator hook run across the verified executable spans. Defaults
   * to `syscallPolicy` so downstream policy layers (such as derived seccomp-bpf) can inspect
   * or tighten the same spans without duplicating ELF parsing.
   */
  syscallPolicy?: SyscallPolicyEvaluator;
  /** Target Linux architecture descriptor; defaults to `DEFAULT_ARCH` (`linux-x86_64`). */
  arch?: ArchDescriptor;
};

export type SegmentFacts = {
  index: number;
  type: number;
  flags: number;
  perms: string;
  file_offset: number;
  vaddr: number;
  file_size: number;
  memory_size: number;
  align: number;
};

export type RegionFacts = {
  range_id: string;
  kind: ImageSpanKind;
  file_offset: number;
  vaddr: number;
  capacity: number;
  used_length: number;
  bytes: number;
  sha256: string;
  audited: boolean;
};

export type EnvelopeFacts = {
  vaddr: number;
  file_offset: number;
  bytes: number;
  sha256: string;
};

export type ElfFacts = {
  bytes: number;
  sha256: string;
  type: number;
  machine: number;
  entry: number;
  segments: SegmentFacts[];
  regions: RegionFacts[];
  envelope: EnvelopeFacts;
};

export type ElfVerifyResult = {
  ok: boolean;
  code: string;
  message: string;
  /** File offset of the first refused byte, when the refusal names one. */
  offset: number | null;
  bytesHex: string | null;
  violatedInvariant: string | null;
  elf: ElfFacts;
  syscalls: SyscallSite[];
};

function parseHexBytes(hex: string): number[] {
  const clean = hex.replace(/\s+/g, "");
  const out: number[] = [];
  for (let i = 0; i + 1 < clean.length; i += 2) {
    out.push(parseInt(clean.slice(i, i + 2), 16));
  }
  return out;
}

export const ENVELOPE_BYTES: readonly number[] = parseHexBytes(ENVELOPE_HEX);
export const PIE_ENVELOPE_BYTES: readonly number[] = parseHexBytes(PIE_ENVELOPE_HEX);

export function isPinnedEnvelopeDigest(value: string): boolean {
  return value === ENVELOPE_SHA256 || value === PIE_ENVELOPE_SHA256;
}

export function hasElfMagic(bytes: readonly number[]): boolean {
  return (
    bytes.length >= 4 &&
    (bytes[0] as number) === 0x7f &&
    (bytes[1] as number) === 0x45 &&
    (bytes[2] as number) === 0x4c &&
    (bytes[3] as number) === 0x46
  );
}

/** Result of inspecting an image's startup envelope bytes and SHA-256 digest. */
export type ImageEnvelopeCheck =
  | { kind: "raw"; ok: true; digest: string }
  | {
      kind: "pinned";
      ok: true;
      elfType: number;
      vaddr: number;
      fileOffset: number;
      bytes: number;
      digest: string;
    }
  | {
      kind: "invalid";
      ok: false;
      code: string;
      message: string;
      offset: number | null;
      actualDigest: string | null;
      expectedDigest: string | null;
    };

function readU16(bytes: readonly number[], at: number): number {
  return (bytes[at] as number) + (bytes[at + 1] as number) * 0x100;
}

function readU32(bytes: readonly number[], at: number): number {
  return (
    (bytes[at] as number) +
    (bytes[at + 1] as number) * 0x100 +
    (bytes[at + 2] as number) * 0x10000 +
    (bytes[at + 3] as number) * 0x1000000
  );
}

/**
 * Reads a 64-bit little-endian field as a number. A value above 2^53 cannot be used as a
 * byte offset without losing a byte, so it is refused as unreadable instead of rounded.
 */
function readU64(bytes: readonly number[], at: number): number | null {
  const low = readU32(bytes, at);
  const high = readU32(bytes, at + 4);
  if (high > 0x1fffff) {
    return null;
  }
  const value = high * 4294967296 + low;
  return Number.isSafeInteger(value) ? value : null;
}

function digest(bytes: readonly number[]): string {
  const buffer = Buffer.alloc(bytes.length);
  for (let i = 0; i < bytes.length; i++) {
    buffer[i] = bytes[i] as number;
  }
  return "sha256:" + createHash("sha256").update(buffer).digest("hex");
}

function permsOf(flags: number): string {
  let out = "";
  if ((flags & PF_R) !== 0) out += "r";
  if ((flags & PF_W) !== 0) out += "w";
  if ((flags & PF_X) !== 0) out += "x";
  return out === "" ? "none" : out;
}

export function isAuditedSyscallBundle(mode: string, sideEffectClass: string): boolean {
  return mode === "audited_syscall_primitive" && sideEffectClass.startsWith("syscall:");
}

type EnvelopePin = {
  vaddr: number;
  bytes: readonly number[];
  sha256: string;
};

function envelopePinFor(arch: ArchDescriptor, elfType: number): EnvelopePin | null {
  if (arch.id !== X86_64_ARCH.id) {
    return null;
  }
  if (elfType === ET_EXEC) {
    return { vaddr: ENVELOPE_VA, bytes: ENVELOPE_BYTES, sha256: ENVELOPE_SHA256 };
  }
  if (elfType === ET_DYN) {
    return { vaddr: PIE_ENVELOPE_VA, bytes: PIE_ENVELOPE_BYTES, sha256: PIE_ENVELOPE_SHA256 };
  }
  return null;
}

function envelopePinsConsistent(): boolean {
  return digest(ENVELOPE_BYTES) === ENVELOPE_SHA256 && digest(PIE_ENVELOPE_BYTES) === PIE_ENVELOPE_SHA256;
}

/**
 * Inspects an image's startup envelope and computes its real SHA-256 digest from the image
 * bytes. Raw-range images without ELF magic return `none:unpinned`. ELF64 images must carry
 * the pinned envelope for their ELF type (`ET_EXEC` or static PIE `ET_DYN`), and every byte
 * plus the SHA-256 digest must match the pin.
 */
export function inspectImageEnvelope(image: readonly number[]): ImageEnvelopeCheck {
  if (envelopePinsConsistent() === false) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-envelope",
      message: "the pinned envelope bytes do not match the pinned digest",
      offset: null,
      actualDigest: null,
      expectedDigest: null,
    };
  }
  if (hasElfMagic(image) === false) {
    return { kind: "raw", ok: true, digest: NONE_ENVELOPE_DIGEST };
  }
  if (image.length < ELF_HEADER_BYTES || image.length > MAX_IMAGE_BYTES) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-malformed",
      message: "the ELF64 image length is out of bounds",
      offset: 0,
      actualDigest: null,
      expectedDigest: null,
    };
  }
  if (
    (image[4] as number) !== 2 ||
    (image[5] as number) !== 1 ||
    (image[6] as number) !== 1 ||
    (image[7] as number) !== 0
  ) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-malformed",
      message: "the ELF64 header identification is not Linux x86_64 little-endian",
      offset: 4,
      actualDigest: null,
      expectedDigest: null,
    };
  }
  const type = readU16(image, 16);
  const machine = readU16(image, 18);
  const version = readU32(image, 20);
  if (machine === AARCH64_ARCH.elfMachine && version === 1) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-envelope",
      message: "no pinned startup envelope is defined for aarch64",
      offset: 18,
      actualDigest: null,
      expectedDigest: null,
    };
  }
  if (machine !== DEFAULT_ARCH.elfMachine || version !== 1) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-malformed",
      message: "the ELF64 header is not x86_64 version 1",
      offset: 18,
      actualDigest: null,
      expectedDigest: null,
    };
  }
  const pin = envelopePinFor(X86_64_ARCH, type);
  if (pin === null) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-type",
      message: "e_type is " + String(type) + "; only ET_EXEC or static PIE ET_DYN carries a pinned envelope",
      offset: 16,
      actualDigest: null,
      expectedDigest: null,
    };
  }
  const entry = readU64(image, 24);
  const phoff = readU64(image, 32);
  const ehsize = readU16(image, 52);
  const phentsize = readU16(image, 54);
  const phnum = readU16(image, 56);
  if (
    entry === null ||
    phoff === null ||
    ehsize !== ELF_HEADER_BYTES ||
    phentsize !== PROGRAM_HEADER_BYTES ||
    phnum < 1 ||
    phnum > MAX_PROGRAM_HEADERS ||
    phoff < ELF_HEADER_BYTES ||
    phoff + phnum * PROGRAM_HEADER_BYTES > image.length
  ) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-malformed",
      message: "the ELF64 program header table is malformed",
      offset: 32,
      actualDigest: null,
      expectedDigest: pin.sha256,
    };
  }

  let envelopeOffset: number | null = null;
  let envelopeFileSize = 0;
  let hasNonExecStack = false;
  for (let index = 0; index < phnum; index++) {
    const at = phoff + index * PROGRAM_HEADER_BYTES;
    const pType = readU32(image, at);
    const pFlags = readU32(image, at + 4);
    const pOffset = readU64(image, at + 8);
    const pVaddr = readU64(image, at + 16);
    const pFilesz = readU64(image, at + 32);
    const pMemsz = readU64(image, at + 40);
    if (pOffset === null || pVaddr === null || pFilesz === null || pMemsz === null) {
      return {
        kind: "invalid",
        ok: false,
        code: "elf-malformed",
        message: "program header " + String(index) + " holds a field past 2^53",
        offset: at,
        actualDigest: null,
        expectedDigest: pin.sha256,
      };
    }
    if (pType === PT_INTERP) {
      return {
        kind: "invalid",
        ok: false,
        code: "elf-interpreter",
        message: "the image requests a PT_INTERP interpreter",
        offset: at,
        actualDigest: null,
        expectedDigest: pin.sha256,
      };
    }
    if (pType === PT_DYNAMIC) {
      return {
        kind: "invalid",
        ok: false,
        code: "elf-dynamic",
        message: "the image carries a PT_DYNAMIC section",
        offset: at,
        actualDigest: null,
        expectedDigest: pin.sha256,
      };
    }
    if (pType === PT_GNU_STACK) {
      if ((pFlags & PF_X) !== 0) {
        return {
          kind: "invalid",
          ok: false,
          code: "elf-stack",
          message: "the image requests an executable stack",
          offset: at + 4,
          actualDigest: null,
          expectedDigest: pin.sha256,
        };
      }
      hasNonExecStack = true;
      continue;
    }
    if (pType === PT_LOAD && (pFlags & PF_X) !== 0) {
      if ((pFlags & PF_W) !== 0 || (pFlags & PF_R) === 0) {
        return {
          kind: "invalid",
          ok: false,
          code: "elf-wx",
          message: "executable segment " + String(index) + " violates W^X",
          offset: at + 4,
          actualDigest: null,
          expectedDigest: pin.sha256,
        };
      }
      if (pVaddr === pin.vaddr) {
        envelopeOffset = pOffset;
        envelopeFileSize = pFilesz;
      }
    }
  }
  if (hasNonExecStack === false) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-stack",
      message: "the image has no non-executable PT_GNU_STACK header",
      offset: phoff,
      actualDigest: null,
      expectedDigest: pin.sha256,
    };
  }
  if (envelopeOffset === null) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-envelope",
      message: "no executable segment starts at the pinned envelope address " + String(pin.vaddr),
      offset: null,
      actualDigest: null,
      expectedDigest: pin.sha256,
    };
  }
  if (entry !== pin.vaddr) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-entry",
      message: "e_entry is " + String(entry) + ", expected pinned envelope address " + String(pin.vaddr),
      offset: 24,
      actualDigest: null,
      expectedDigest: pin.sha256,
    };
  }
  if (envelopeFileSize < pin.bytes.length || envelopeOffset + pin.bytes.length > image.length) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-envelope",
      message: "the executable segment is shorter than the pinned envelope",
      offset: envelopeOffset,
      actualDigest: null,
      expectedDigest: pin.sha256,
    };
  }
  const actualBytes: number[] = [];
  let mismatchAt: number | null = null;
  for (let i = 0; i < pin.bytes.length; i++) {
    const b = image[envelopeOffset + i] as number;
    actualBytes.push(b);
    if (mismatchAt === null && b !== (pin.bytes[i] as number)) {
      mismatchAt = i;
    }
  }
  const actualDigest = digest(actualBytes);
  if (mismatchAt !== null || actualDigest !== pin.sha256) {
    return {
      kind: "invalid",
      ok: false,
      code: "elf-envelope",
      message:
        mismatchAt !== null
          ? "the envelope byte at offset " + String(mismatchAt) + " is not the pinned byte"
          : "the envelope digest " + actualDigest + " does not match pinned digest " + pin.sha256,
      offset: mismatchAt !== null ? envelopeOffset + mismatchAt : envelopeOffset,
      actualDigest,
      expectedDigest: pin.sha256,
    };
  }
  return {
    kind: "pinned",
    ok: true,
    elfType: type,
    vaddr: pin.vaddr,
    fileOffset: envelopeOffset,
    bytes: pin.bytes.length,
    digest: actualDigest,
  };
}

export function verifyElf(image: readonly number[], options: ElfVerifyOptions = {}): ElfVerifyResult {
  const arch: ArchDescriptor = options.arch ?? DEFAULT_ARCH;
  const envelopeBytes: readonly number[] =
    arch.id === X86_64_ARCH.id ? ENVELOPE_BYTES : parseHexBytes(arch.envelopeHex);
  const base: ElfVerifyResult = {
    ok: false,
    code: "rejected",
    message: "",
    offset: null,
    bytesHex: null,
    violatedInvariant: null,
    elf: {
      bytes: image.length,
      sha256: digest(image),
      type: 0,
      machine: 0,
      entry: 0,
      segments: [],
      regions: [],
      envelope: {
        vaddr: arch.envelopeVa,
        file_offset: 0,
        bytes: envelopeBytes.length,
        sha256: arch.envelopeSha256,
      },
    },
    syscalls: [],
  };

  /** A refusal at an image offset, with the byte there shown as hex. */
  function refuse(code: string, message: string, offset: number | null, invariant: string): ElfVerifyResult {
    return {
      ...base,
      code,
      message,
      offset,
      bytesHex: offset !== null && offset >= 0 && offset < image.length ? toHex([image[offset] as number]) : null,
      violatedInvariant: invariant,
    };
  }

  const layout: ElfLayout = options.layout ?? "envelope";

  // The pinned envelope is a constant of the verifier, so when the envelope layout is
  // requested it is checked before the image is read at all.
  if (layout === "envelope") {
    if (arch.envelopeHex === "" || arch.envelopeSha256 === "") {
      return refuse(
        "elf-envelope",
        "no pinned startup envelope is defined for " + arch.archName + "; pass --layout standalone",
        null,
        "envelope pin",
      );
    }
    if (digest(envelopeBytes) !== arch.envelopeSha256) {
      return refuse("elf-envelope", "the pinned envelope bytes do not match the pinned digest", null, "envelope pin");
    }
  }

  if (image.length < ELF_HEADER_BYTES) {
    return refuse(
      "elf-malformed",
      "the image is " + String(image.length) + " bytes; an ELF64 header is " + String(ELF_HEADER_BYTES),
      0,
      "ELF header",
    );
  }
  if (
    (image[0] as number) !== 0x7f ||
    (image[1] as number) !== 0x45 ||
    (image[2] as number) !== 0x4c ||
    (image[3] as number) !== 0x46
  ) {
    return refuse("elf-malformed", "the image does not start with the ELF magic", 0, "ELF header");
  }
  if ((image[4] as number) !== arch.elfClass) {
    return refuse("elf-malformed", "the image is not ELFCLASS64", 4, "ELF header");
  }
  if ((image[5] as number) !== arch.elfData) {
    return refuse("elf-malformed", "the image is not ELFDATA2LSB", 5, "ELF header");
  }
  if ((image[6] as number) !== 1) {
    return refuse("elf-malformed", "the image's ELF version is not EV_CURRENT", 6, "ELF header");
  }
  if ((image[7] as number) !== 0) {
    return refuse("elf-malformed", "the image names an OS ABI that this profile does not define", 7, "ELF header");
  }
  if (image.length > MAX_IMAGE_BYTES) {
    return refuse(
      "elf-layout",
      "the image is " + String(image.length) + " bytes, past the " + String(MAX_IMAGE_BYTES) + "-byte bound",
      null,
      "image bound",
    );
  }

  const type = readU16(image, 16);
  const machine = readU16(image, 18);
  const version = readU32(image, 20);
  base.elf.type = type;
  base.elf.machine = machine;

  if (machine !== arch.elfMachine) {
    return refuse("elf-machine", "e_machine is " + String(machine) + "; the target is " + arch.archName, 18, "ELF header");
  }
  if (version !== 1) {
    return refuse("elf-malformed", "e_version is not 1", 20, "ELF header");
  }
  if (type !== ET_EXEC && type !== ET_DYN) {
    return refuse(
      "elf-type",
      "e_type is " + String(type) + "; only ET_EXEC or static PIE ET_DYN is a whole program",
      16,
      "ELF header",
    );
  }

  const entry = readU64(image, 24);
  const phoff = readU64(image, 32);
  const shoff = readU64(image, 40);
  if (entry === null || phoff === null || shoff === null) {
    return refuse("elf-malformed", "an ELF header field is larger than a byte offset can be", 24, "ELF header");
  }
  const ehsize = readU16(image, 52);
  const phentsize = readU16(image, 54);
  const phnum = readU16(image, 56);
  const shentsize = readU16(image, 58);
  const shnum = readU16(image, 60);
  base.elf.entry = entry;

  if (ehsize !== ELF_HEADER_BYTES) {
    return refuse("elf-malformed", "e_ehsize is " + String(ehsize) + ", not 64", 52, "ELF header");
  }
  if (phentsize !== PROGRAM_HEADER_BYTES) {
    return refuse("elf-malformed", "e_phentsize is " + String(phentsize) + ", not 56", 54, "ELF header");
  }
  if (phnum < 1 || phnum > MAX_PROGRAM_HEADERS) {
    return refuse(
      "elf-malformed",
      "e_phnum is " + String(phnum) + "; a whole program has 1 to " + String(MAX_PROGRAM_HEADERS),
      56,
      "ELF header",
    );
  }
  if (phoff < ELF_HEADER_BYTES || phoff + phnum * PROGRAM_HEADER_BYTES > image.length) {
    return refuse("elf-malformed", "the program header table lies outside the image", 32, "program headers");
  }

  if (shnum > 0) {
    if (shoff === 0 || shentsize !== SECTION_HEADER_BYTES || shnum > MAX_SECTION_HEADERS) {
      return refuse("elf-malformed", "the section header table is malformed", 58, "section headers");
    }
    if (shoff + shnum * SECTION_HEADER_BYTES > image.length) {
      return refuse("elf-malformed", "the section header table lies outside the image", 40, "section headers");
    }
  } else if (shoff !== 0) {
    return refuse("elf-malformed", "e_shoff is set but e_shnum is 0", 60, "section headers");
  }

  type LoadSegment = {
    index: number;
    flags: number;
    fileOffset: number;
    vaddr: number;
    fileSize: number;
    memorySize: number;
    align: number;
  };
  const loads: LoadSegment[] = [];
  const segments: SegmentFacts[] = [];
  let stackHeader: { at: number; flags: number } | null = null;

  for (let index = 0; index < phnum; index++) {
    const at = phoff + index * PROGRAM_HEADER_BYTES;
    const pType = readU32(image, at);
    const pFlags = readU32(image, at + 4);
    const pOffset = readU64(image, at + 8);
    const pVaddr = readU64(image, at + 16);
    const pFilesz = readU64(image, at + 32);
    const pMemsz = readU64(image, at + 40);
    const pAlign = readU64(image, at + 48);
    if (pOffset === null || pVaddr === null || pFilesz === null || pMemsz === null || pAlign === null) {
      return refuse("elf-malformed", "program header " + String(index) + " holds a field past 2^53", at, "program headers");
    }
    segments.push({
      index,
      type: pType,
      flags: pFlags,
      perms: permsOf(pFlags),
      file_offset: pOffset,
      vaddr: pVaddr,
      file_size: pFilesz,
      memory_size: pMemsz,
      align: pAlign,
    });

    if (pType === PT_INTERP) {
      return refuse("elf-interpreter", "the image requests a PT_INTERP interpreter", at, "program headers");
    }
    if (pType === PT_DYNAMIC) {
      return refuse("elf-dynamic", "the image carries a PT_DYNAMIC section", at, "program headers");
    }
    if (pType === PT_TLS) {
      return refuse("elf-layout", "the image carries thread-local storage, which needs a runtime", at, "program headers");
    }
    if (pType === PT_GNU_STACK) {
      if (stackHeader !== null) {
        return refuse("elf-program-header", "the image has more than one PT_GNU_STACK header", at, "program headers");
      }
      stackHeader = { at, flags: pFlags };
      continue;
    }
    if (pType === PT_LOAD) {
      loads.push({
        index,
        flags: pFlags,
        fileOffset: pOffset,
        vaddr: pVaddr,
        fileSize: pFilesz,
        memorySize: pMemsz,
        align: pAlign,
      });
      continue;
    }
    if (
      pType === PT_NOTE ||
      pType === PT_PHDR ||
      pType === PT_GNU_RELRO ||
      pType === PT_GNU_PROPERTY
    ) {
      continue;
    }
    return refuse("elf-program-header", "program header " + String(index) + " has type " + String(pType), at, "program headers");
  }
  base.elf.segments = segments;

  if (stackHeader === null) {
    return refuse(
      "elf-stack",
      "the image has no PT_GNU_STACK header, so its stack would be executable",
      phoff,
      "stack permissions",
    );
  }
  if ((stackHeader.flags & PF_X) !== 0) {
    return refuse("elf-stack", "the image requests an executable stack", stackHeader.at + 4, "stack permissions");
  }

  if (loads.length === 0) {
    return refuse("elf-layout", "the image has no PT_LOAD segment", phoff, "segments");
  }

  for (const load of loads) {
    if (load.fileOffset % arch.pageBytes !== 0 || load.vaddr % arch.pageBytes !== 0) {
      return refuse(
        "elf-segment-unaligned",
        "segment " + String(load.index) + " is not page-aligned (offset " + String(load.fileOffset) +
          ", address " + String(load.vaddr) + ")",
        null,
        "segments",
      );
    }
    // A static PIE is placed by its loader relative to a base the kernel chooses, so its
    // first segment legitimately sits at image-relative address 0. Only an `ET_EXEC` image
    // names absolute addresses, and there a segment that maps the null page is refused.
    if (type === ET_EXEC && load.vaddr < arch.pageBytes) {
      return refuse("elf-layout", "segment " + String(load.index) + " maps the null page", null, "segments");
    }
    if (load.fileSize > 0 && load.fileOffset + load.fileSize > image.length) {
      return refuse(
        "elf-layout",
        "segment " + String(load.index) + " ends at file offset " + String(load.fileOffset + load.fileSize) +
          ", past the " + String(image.length) + "-byte image",
        null,
        "segments",
      );
    }
    if (load.fileOffset > image.length) {
      return refuse(
        "elf-layout",
        "segment " + String(load.index) + " names file offset " + String(load.fileOffset) +
          ", past the " + String(image.length) + "-byte image",
        null,
        "segments",
      );
    }
    if (load.fileSize > load.memorySize) {
      return refuse("elf-layout", "segment " + String(load.index) + " has p_filesz larger than p_memsz", null, "segments");
    }
    if (load.memorySize > MAX_IMAGE_BYTES) {
      return refuse(
        "elf-layout",
        "segment " + String(load.index) + " maps " + String(load.memorySize) + " bytes, past the " +
          String(MAX_IMAGE_BYTES) + "-byte image bound",
        null,
        "segments",
      );
    }
    if ((load.flags & PF_R) === 0) {
      return refuse("elf-wx", "segment " + String(load.index) + " is not readable", null, "segment permissions");
    }
    if ((load.flags & PF_W) !== 0 && (load.flags & PF_X) !== 0) {
      return refuse("elf-wx", "segment " + String(load.index) + " is both writable and executable", null, "segment permissions");
    }
  }

  const byAddress = loads.slice();
  byAddress.sort((a, b) => a.vaddr - b.vaddr);
  for (let i = 1; i < byAddress.length; i++) {
    const previous = byAddress[i - 1] as LoadSegment;
    const current = byAddress[i] as LoadSegment;
    if (previous.vaddr + previous.memorySize > current.vaddr) {
      return refuse(
        "elf-segment-overlap",
        "segments " + String(previous.index) + " and " + String(current.index) + " overlap in memory",
        null,
        "segments",
      );
    }
  }
  const byOffset = loads.slice();
  byOffset.sort((a, b) => a.fileOffset - b.fileOffset);
  for (let i = 1; i < byOffset.length; i++) {
    const previous = byOffset[i - 1] as LoadSegment;
    const current = byOffset[i] as LoadSegment;
    if (previous.fileOffset + previous.fileSize > current.fileOffset) {
      return refuse(
        "elf-segment-overlap",
        "segments " + String(previous.index) + " and " + String(current.index) + " overlap in the file",
        null,
        "segments",
      );
    }
  }

  const executable = loads.filter((load) => (load.flags & PF_X) !== 0);
  if (executable.length === 0) {
    return refuse("elf-layout", "the image has no executable segment", phoff, "segments");
  }
  executable.sort((a, b) => a.fileOffset - b.fileOffset);
  for (const seg of executable) {
    if (seg.fileSize !== seg.memorySize) {
      return refuse("elf-layout", "the executable segment has a zero-filled tail", null, "segments");
    }
    if (arch.insnAlign > 1 && seg.fileSize % arch.insnAlign !== 0) {
      return refuse(
        "elf-layout",
        "executable segment " + String(seg.index) + " size " + String(seg.fileSize) +
          " is not a multiple of " + String(arch.insnAlign),
        null,
        "segments",
      );
    }
  }

  let envelopeSeg: LoadSegment | null = null;
  let envelopeLen = 0;
  if (layout === "envelope") {
    const pin = envelopePinFor(arch, type);
    if (pin === null) {
      return refuse(
        "elf-envelope",
        "no pinned startup envelope is defined for " + arch.archName + "; pass --layout standalone",
        null,
        "envelope pin",
      );
    }
    base.elf.envelope = {
      vaddr: pin.vaddr,
      file_offset: 0,
      bytes: pin.bytes.length,
      sha256: "",
    };
    for (const seg of executable) {
      if (seg.vaddr === pin.vaddr) {
        envelopeSeg = seg;
        break;
      }
    }
    if (envelopeSeg === null) {
      const firstCode = executable[0] as LoadSegment;
      return refuse(
        "elf-envelope",
        "the executable segment starts at " + String(firstCode.vaddr) + "; the pinned envelope starts at " + String(pin.vaddr),
        null,
        "envelope pin",
      );
    }
    base.elf.envelope.file_offset = envelopeSeg.fileOffset;
    if (envelopeSeg.fileSize < pin.bytes.length) {
      return refuse("elf-envelope", "the executable segment is shorter than the pinned envelope", null, "envelope pin");
    }
    if (entry !== pin.vaddr) {
      return refuse(
        "elf-entry",
        "e_entry is " + String(entry) + "; every image is entered at the pinned envelope, " + String(pin.vaddr),
        24,
        "entry point",
      );
    }
    const actualEnvelope: number[] = [];
    let mismatchAt: number | null = null;
    for (let i = 0; i < pin.bytes.length; i++) {
      const byte = image[envelopeSeg.fileOffset + i] as number;
      actualEnvelope.push(byte);
      if (mismatchAt === null && byte !== (pin.bytes[i] as number)) {
        mismatchAt = i;
      }
    }
    const actualDigest = digest(actualEnvelope);
    base.elf.envelope.sha256 = actualDigest;
    if (mismatchAt !== null) {
      return refuse(
        "elf-envelope",
        "the envelope byte at offset " + String(mismatchAt) + " is not the pinned byte",
        envelopeSeg.fileOffset + mismatchAt,
        "envelope pin",
      );
    }
    if (actualDigest !== pin.sha256) {
      return refuse(
        "elf-envelope",
        "the envelope digest " + actualDigest + " does not match the pinned digest " + pin.sha256,
        envelopeSeg.fileOffset,
        "envelope pin",
      );
    }
    // The pinned envelope reads stdin at envelope+0x1000 and formats decimal digits down from
    // envelope+0x2800, so a readable-writable segment must cover [vaddr+0x1000, vaddr+0x3000).
    const rwStart = pin.vaddr + 0x1000;
    const rwEnd = pin.vaddr + 0x3000;
    let hasEnvelopeScratch = false;
    for (const load of loads) {
      if (
        (load.flags & PF_W) !== 0 &&
        (load.flags & PF_X) === 0 &&
        load.vaddr <= rwStart &&
        load.vaddr + load.memorySize >= rwEnd
      ) {
        hasEnvelopeScratch = true;
        break;
      }
    }
    if (hasEnvelopeScratch === false) {
      return refuse(
        "elf-layout",
        "the image has no writable scratch segment covering " + String(rwStart) + ".." + String(rwEnd),
        null,
        "segments",
      );
    }
    envelopeLen = pin.bytes.length;
  } else {
    base.elf.envelope = {
      vaddr: 0,
      file_offset: 0,
      bytes: 0,
      sha256: "",
    };
  }

  if (shnum > 0) {
    for (let index = 0; index < shnum; index++) {
      const at = shoff + index * SECTION_HEADER_BYTES;
      const shType = readU32(image, at + 4);
      if (shType === SHT_RELA || shType === SHT_REL) {
        return refuse("elf-relocation", "section " + String(index) + " holds relocations", at, "relocations");
      }
      if (shType === SHT_DYNAMIC) {
        return refuse("elf-dynamic", "section " + String(index) + " is a dynamic section", at, "dynamic linking");
      }
      const shOffset = readU64(image, at + 24);
      const shSize = readU64(image, at + 32);
      if (shOffset === null || shSize === null) {
        return refuse("elf-malformed", "section " + String(index) + " holds a field past 2^53", at, "section headers");
      }
      // A NOBITS section (bss) has no bytes in the file, so its offset may lie past EOF.
      if (shType !== SHT_NOBITS && shSize > 0 && shOffset + shSize > image.length) {
        return refuse("elf-layout", "section " + String(index) + " lies outside the image", at, "section headers");
      }
    }
  }

  const segmentFor = (fileOffset: number, capacity: number): LoadSegment | null => {
    for (const seg of executable) {
      if (fileOffset >= seg.fileOffset && fileOffset + capacity <= seg.fileOffset + seg.fileSize) {
        return seg;
      }
    }
    return null;
  };

  type Span = {
    id: string;
    kind: ImageSpanKind;
    offset: number;
    vaddr: number;
    capacity: number;
    used: number;
    audited: boolean;
    sideEffectClass: string | null;
    seg: LoadSegment;
  };
  const spans: Span[] = [];
  const seenIds: string[] = [];
  if (envelopeSeg !== null) {
    spans.push({
      id: "envelope",
      kind: "envelope",
      offset: envelopeSeg.fileOffset,
      vaddr: envelopeSeg.vaddr,
      capacity: envelopeLen,
      used: envelopeLen,
      audited: true,
      sideEffectClass: null,
      seg: envelopeSeg,
    });
    seenIds.push("envelope");
  }

  const authored = options.ranges ?? [];
  const catalog = options.catalog ?? [];
  /* A range that holds a catalog placement is in the range table, because the receipt
   * records the pin there, and in the catalog list, because that list is what names the
   * contract. It is one range, verified once as the catalog span. The two records have to
   * describe the same slot, or one of them is describing an image the other does not have. */
  const placed: CatalogRange[] = [];
  const catalogIds: string[] = [];
  for (const entry of catalog) {
    if (catalogIds.indexOf(entry.range_id) >= 0) {
      return refuse("elf-region", "range id " + entry.range_id + " is declared twice", null, "range layout");
    }
    catalogIds.push(entry.range_id);
  }
  const placedRecord = (rangeId: string): CatalogRange | null => {
    for (const entry of catalog) {
      if (entry.range_id === rangeId) {
        return entry;
      }
    }
    return null;
  };
  for (const range of authored) {
    if (seenIds.indexOf(range.range_id) >= 0) {
      return refuse("elf-region", "range id " + range.range_id + " is declared twice", null, "range layout");
    }
    seenIds.push(range.range_id);
    if (range.capacity <= 0 || range.used_length < 0 || range.used_length > range.capacity) {
      return refuse(
        "elf-region",
        "range " + range.range_id + " has less capacity than used length",
        null,
        "range layout",
      );
    }
    if (
      arch.insnAlign > 1 &&
      (range.file_offset % arch.insnAlign !== 0 ||
        range.capacity % arch.insnAlign !== 0 ||
        range.used_length % arch.insnAlign !== 0)
    ) {
      return refuse(
        "elf-region",
        "range " + range.range_id + " offset, capacity, and used_length must be multiples of " + String(arch.insnAlign),
        null,
        "range layout",
      );
    }
    const seg = segmentFor(range.file_offset, range.capacity);
    if (seg === null) {
      return refuse(
        "elf-region",
        "range " + range.range_id + " lies outside the executable segment",
        null,
        "range layout",
      );
    }
    for (const edge of range.allowed_edges) {
      if (edge < 0 || edge >= range.used_length || (arch.insnAlign > 1 && edge % arch.insnAlign !== 0)) {
        return refuse(
          "edge-into-trap",
          "range " + range.range_id + " names invalid edge " + String(edge) + " for used length " + String(range.used_length),
          range.file_offset + Math.max(edge, 0),
          "allowed edges",
        );
      }
    }
    const placement = placedRecord(range.range_id);
    if (placement !== null) {
      if (
        placement.file_offset !== range.file_offset ||
        placement.capacity !== range.capacity ||
        placement.used_length !== range.used_length
      ) {
        return refuse(
          "elf-region",
          "range " + range.range_id + " is declared as a catalog range at offset " +
            String(placement.file_offset) + " and as an authored range at offset " +
            String(range.file_offset),
          null,
          "range layout",
        );
      }
      // Verified once, by the catalog pass below, which holds the facts the policy reads.
      placed.push(placement);
      continue;
    }
    spans.push({
      id: range.range_id,
      kind: "authored",
      offset: range.file_offset,
      vaddr: seg.vaddr + (range.file_offset - seg.fileOffset),
      capacity: range.capacity,
      used: range.used_length,
      audited: false,
      sideEffectClass: null,
      seg,
    });
  }

  const auditedPrimitives = auditedSyscallPrimitives();
  for (const range of catalog) {
    if (range.capacity <= 0 || range.used_length <= 0 || range.used_length > range.capacity) {
      return refuse(
        "elf-region",
        "catalog range " + range.range_id + " has less capacity than used length",
        null,
        "range layout",
      );
    }
    if (
      arch.insnAlign > 1 &&
      (range.file_offset % arch.insnAlign !== 0 ||
        range.capacity % arch.insnAlign !== 0 ||
        range.used_length % arch.insnAlign !== 0)
    ) {
      return refuse(
        "elf-region",
        "catalog range " + range.range_id + " offset, capacity, and used_length must be multiples of " + String(arch.insnAlign),
        null,
        "range layout",
      );
    }
    const seg = segmentFor(range.file_offset, range.capacity);
    if (seg === null) {
      return refuse(
        "elf-region",
        "catalog range " + range.range_id + " lies outside the executable segment",
        null,
        "range layout",
      );
    }
    /* An id the range table also declared is the placement's own entry, which the authored
     * pass above matched and left for this one. Anything else that collides is a second
     * declaration of the same id. */
    if (seenIds.indexOf(range.range_id) >= 0 && placed.indexOf(range) < 0) {
      return refuse("elf-region", "range id " + range.range_id + " is declared twice", null, "range layout");
    }
    seenIds.push(range.range_id);
    const rangeDigest = digest(image.slice(range.file_offset, range.file_offset + range.used_length));
    const verifiedPrimitive = auditedPrimitives.get(rangeDigest);
    const audited =
      isAuditedSyscallBundle(range.verification_mode, range.side_effect_class) &&
      verifiedPrimitive !== undefined &&
      verifiedPrimitive.target === arch.id &&
      verifiedPrimitive.code_bytes === range.used_length &&
      verifiedPrimitive.side_effect_class === range.side_effect_class;
    spans.push({
      id: range.range_id,
      kind: "catalog",
      offset: range.file_offset,
      vaddr: seg.vaddr + (range.file_offset - seg.fileOffset),
      capacity: range.capacity,
      used: range.used_length,
      // A syscall exception is tied to a verified bundle, not to the label: the range's
      // bytes have to be the audited primitive's bytes, at the same length, under the same
      // side-effect class, or the span is not audited and the policy refuses a syscall.
      audited,
      sideEffectClass: audited ? (verifiedPrimitive as AuditedSyscallEntry).side_effect_class : range.side_effect_class,
      seg,
    });
  }

  if (layout === "standalone") {
    if (arch.insnAlign > 1 && entry % arch.insnAlign !== 0) {
      return refuse(
        "elf-entry",
        "e_entry " + String(entry) + " is not aligned to " + String(arch.insnAlign) + " bytes",
        24,
        "entry point",
      );
    }
    let entryMatchesRange = false;
    for (const span of spans) {
      if (span.used > 0 && span.vaddr === entry) {
        entryMatchesRange = true;
        break;
      }
    }
    if (entryMatchesRange === false) {
      return refuse(
        "elf-entry",
        "e_entry " + String(entry) + " does not land at offset 0 of any declared non-empty range",
        24,
        "entry point",
      );
    }
  }

  const bySpanOffset = spans.slice();
  bySpanOffset.sort((a, b) => a.offset - b.offset);
  for (let i = 1; i < bySpanOffset.length; i++) {
    const previous = bySpanOffset[i - 1] as Span;
    const current = bySpanOffset[i] as Span;
    if (previous.offset + previous.capacity > current.offset) {
      return refuse(
        "elf-region",
        "ranges " + previous.id + " and " + current.id + " overlap",
        current.offset,
        "range layout",
      );
    }
  }

  // An authored range holds instructions and then trap padding. Inline data would decode
  // as something, so the sweep has to end exactly at the declared used length.
  for (const span of spans) {
    if (span.kind !== "authored" || span.used === 0) {
      continue;
    }
    const bytes: number[] = [];
    for (let i = span.offset; i < span.offset + span.used; i++) {
      bytes.push(image[i] as number);
    }
    const decoded = decodeForArch(arch, bytes);
    if (decoded.ok === false) {
      return refuse(
        "elf-inline-data",
        "range " + span.id + " byte at offset " + String(decoded.offset) + " does not decode as an instruction: " +
          decoded.message,
        span.offset + decoded.offset,
        "inline data",
      );
    }
  }

  for (const span of spans) {
    const badAt = firstNonTrapOffset(arch, image, span.offset + span.used, span.offset + span.capacity);
    if (badAt >= 0) {
      return refuse(
        "elf-padding",
        "range " + span.id + " has " + toHex([image[badAt] as number]) + " at offset " + String(badAt - span.offset) +
          ", past its used length " + String(span.used) + "; every byte up to capacity must be " + arch.trapPatternHex,
        badAt,
        "trap padding",
      );
    }
  }

  for (const seg of executable) {
    const segStart = seg.fileOffset;
    const segEnd = seg.fileOffset + seg.fileSize;
    const covered = new Uint8Array(seg.fileSize);
    for (const span of spans) {
      if (span.seg !== seg) {
        continue;
      }
      for (let i = span.offset; i < span.offset + span.capacity; i++) {
        covered[i - segStart] = 1;
      }
    }
    for (let i = 0; i < seg.fileSize; i++) {
      if (covered[i] === 1) {
        continue;
      }
      if ((image[segStart + i] as number) === trapByteAt(arch, i)) {
        continue;
      }
      return refuse(
        "elf-coverage",
        "executable byte at image offset " + String(segStart + i) + " belongs to no envelope, range, or " +
          arch.trapPatternHex + " padding",
        segStart + i,
        "executable coverage",
      );
    }
    void segEnd;
  }

  // Report the padding runs across every executable segment as regions of their own, so
  // every executable byte is accounted for in the result.
  const regions: RegionFacts[] = [];
  for (const span of spans) {
    const bytes: number[] = [];
    for (let i = span.offset; i < span.offset + span.used; i++) {
      bytes.push(image[i] as number);
    }
    regions.push({
      range_id: span.id,
      kind: span.kind,
      file_offset: span.offset,
      vaddr: span.vaddr,
      capacity: span.capacity,
      used_length: span.used,
      bytes: span.used,
      sha256: digest(bytes),
      audited: span.audited,
    });
  }
  let paddingIndex = 0;
  for (const seg of executable) {
    const segStart = seg.fileOffset;
    const segEnd = seg.fileOffset + seg.fileSize;
    let at = segStart;
    while (at < segEnd) {
      let inSpan = false;
      for (const span of spans) {
        if (span.seg === seg && at >= span.offset && at < span.offset + span.capacity) {
          inSpan = true;
          break;
        }
      }
      if (inSpan) {
        at++;
        continue;
      }
      const start = at;
      while (at < segEnd) {
        let stillFree = true;
        for (const span of spans) {
          if (span.seg === seg && at >= span.offset && at < span.offset + span.capacity) {
            stillFree = false;
            break;
          }
        }
        if (stillFree === false) {
          break;
        }
        at++;
      }
      const bytes: number[] = [];
      for (let i = start; i < at; i++) {
        bytes.push(image[i] as number);
      }
      regions.push({
        range_id: "padding_" + String(paddingIndex),
        kind: "padding",
        file_offset: start,
        vaddr: seg.vaddr + (start - segStart),
        capacity: at - start,
        used_length: 0,
        bytes: at - start,
        sha256: digest(bytes),
        audited: false,
      });
      paddingIndex++;
    }
  }
  regions.sort((a, b) => a.file_offset - b.file_offset);
  base.elf.regions = regions;

  const syscallSpans: SyscallSpan[] = [];
  for (const span of spans) {
    const bytes: number[] = [];
    for (let i = span.offset; i < span.offset + span.used; i++) {
      bytes.push(image[i] as number);
    }
    syscallSpans.push({
      span_id: span.id,
      kind: span.kind,
      file_offset: span.offset,
      vaddr: span.vaddr,
      bytes,
      audited: span.audited,
      side_effect_class: span.sideEffectClass,
    });
  }
  // A caller may supply its own policy over the same verified spans, so a layer such as a
  // derived seccomp filter reads the spans without parsing the image again.
  const customPolicy: SyscallPolicyEvaluator | undefined = options.syscallPolicy;
  const policy: SyscallPolicyResult =
    customPolicy === undefined ? syscallPolicy(syscallSpans, arch) : customPolicy(syscallSpans);
  base.syscalls = policy.sites;
  if (policy.ok === false) {
    return {
      ...base,
      code: policy.code,
      message: policy.message,
      offset: policy.offset,
      bytesHex: policy.bytesHex,
      violatedInvariant: policy.violatedInvariant,
    };
  }

  return {
    ...base,
    ok: true,
    code: "verified",
    message: "ELF64 image verified",
  };
}
