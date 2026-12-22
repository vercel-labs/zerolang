/**
 * A hand-written ELF64 container for the whole-program guest tests.
 *
 * The instruction bytes come from the caller as hex, written out by hand; nothing here
 * emits an instruction. This module writes the 64-byte ELF header and the program headers
 * around those bytes, and copies the bytes verbatim, the same way a hand-authored example
 * carries its header.
 *
 * Layout of the image, all of it page-aligned so a loader can map each segment at its
 * linked address without shifting a byte:
 *
 *   0x0000  ELF header and three program headers   (R,   vaddr 0x400000)
 *   0x1000  the code segment                       (RX,  vaddr 0x401000)
 *   0x2000  the data segment                       (R,   vaddr 0x402000)
 */

export const IMAGE_BASE: number = 0x400000;
export const CODE_VA: number = 0x401000;
export const DATA_VA: number = 0x402000;
export const HEADER_BYTES: number = 0x200;
export const CODE_OFFSET: number = 0x1000;
export const DATA_OFFSET: number = 0x2000;

function write16(out: Uint8Array, at: number, value: number): void {
  out[at] = value & 0xff;
  out[at + 1] = (value >> 8) & 0xff;
}

function write32(out: Uint8Array, at: number, value: number): void {
  let v = BigInt(value);
  for (let i = 0; i < 4; i++) {
    out[at + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function write64(out: Uint8Array, at: number, value: number): void {
  let v = BigInt(value);
  for (let i = 0; i < 8; i++) {
    out[at + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function parseHex(hex: string): number[] {
  const clean: string = hex.replace(/\s+/g, "");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) out.push(parseInt(clean.slice(i, i + 2), 16));
  return out;
}

/**
 * One program header: type, flags, file offset, virtual address, file size, memory size.
 * Every other field is the value a static executable needs.
 */
function programHeader(
  out: Uint8Array,
  index: number,
  type: number,
  flags: number,
  offset: number,
  vaddr: number,
  fileSize: number,
  memorySize: number,
): void {
  const at: number = 64 + index * 56;
  write32(out, at, type);
  write32(out, at + 4, flags);
  write64(out, at + 8, offset);
  write64(out, at + 16, vaddr);
  write64(out, at + 24, vaddr);
  write64(out, at + 32, fileSize);
  write64(out, at + 40, memorySize);
  write64(out, at + 48, 0x1000);
}

export type ImageOptions = {
  /** Hand-written code bytes, as spaced or unspaced hex. */
  codeHex: string;
  /** Hand-written data bytes, copied into the data segment. */
  dataHex?: string;
  /** Map the data segment writable, so a program under test can write it. */
  dataWrite?: boolean;
  /** Extra zero bytes at the end of the code segment, never entered. */
  codePad?: number;
  /** Bytes to place before the code inside the segment, never entered. */
  codePrefix?: number;
  /** Entry point, defaulting to the first code byte. */
  entry?: number;
};

/** Bytes for one whole static executable at the fixed addresses above. */
export function elfImage(options: ImageOptions): Uint8Array {
  const code: number[] = parseHex(options.codeHex);
  const data: number[] = parseHex(options.dataHex ?? "");
  const prefix: number = options.codePrefix ?? 0;
  const pad: number = options.codePad ?? 0;
  const codeSize: number = prefix + code.length + pad;
  const out: Uint8Array = new Uint8Array(Math.max(DATA_OFFSET + data.length, CODE_OFFSET + codeSize));

  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = 2; /* ELFCLASS64 */
  out[5] = 1; /* ELFDATA2LSB */
  out[6] = 1; /* EV_CURRENT */
  write16(out, 16, 2); /* ET_EXEC */
  write16(out, 18, 62); /* EM_X86_64 */
  write32(out, 20, 1);
  write64(out, 24, options.entry ?? CODE_VA + prefix);
  write64(out, 32, 64); /* e_phoff */
  write64(out, 40, 0);
  write32(out, 48, 0);
  write16(out, 52, 64);
  write16(out, 54, 56);
  write16(out, 56, 3);
  write16(out, 58, 64);
  write16(out, 60, 0);
  write16(out, 62, 0);

  programHeader(out, 0, 1, 4, 0, IMAGE_BASE, HEADER_BYTES, HEADER_BYTES);
  programHeader(out, 1, 1, 5, CODE_OFFSET, CODE_VA, codeSize, codeSize);
  programHeader(out, 2, 1, options.dataWrite === true ? 6 : 4, DATA_OFFSET, DATA_VA, data.length, data.length);

  for (let i = 0; i < code.length; i++) out[CODE_OFFSET + prefix + i] = code[i] as number;
  for (let i = 0; i < data.length; i++) out[DATA_OFFSET + i] = data[i] as number;
  return out;
}

export type MultiPageSegment = {
  /** Segment permissions: `4` (R), `5` (RX), `6` (RW), or `0` (PROT_NONE guard page). */
  flags: number;
  vaddr: number;
  fileOffset: number;
  /** File-backed bytes (`0` for zero-filled RW or `PROT_NONE` guard pages). */
  bytes?: readonly number[];
  memorySize: number;
};

/**
 * Emits a static ET_EXEC ELF64 image with arbitrary page-aligned `PT_LOAD` segments,
 * including `PROT_NONE` (`flags = 0`) guard pages separating disjoint regions.
 */
export function elfMultiPageImage(entry: number, segments: readonly MultiPageSegment[]): Uint8Array {
  const phnum = segments.length + 1; // +1 for ELF header R segment at IMAGE_BASE
  let maxEnd = HEADER_BYTES;
  for (let i = 0; i < segments.length; i++) {
    const s = segments[i]!;
    const flen = s.bytes !== undefined ? s.bytes.length : 0;
    if (s.fileOffset + flen > maxEnd) maxEnd = s.fileOffset + flen;
  }
  const out = new Uint8Array(maxEnd);
  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = 2; /* ELFCLASS64 */
  out[5] = 1; /* ELFDATA2LSB */
  out[6] = 1; /* EV_CURRENT */
  write16(out, 16, 2); /* ET_EXEC */
  write16(out, 18, 62); /* EM_X86_64 */
  write32(out, 20, 1);
  write64(out, 24, entry);
  write64(out, 32, 64); /* e_phoff */
  write64(out, 40, 0);
  write32(out, 48, 0);
  write16(out, 52, 64);
  write16(out, 54, 56);
  write16(out, 56, phnum);
  write16(out, 58, 64);
  write16(out, 60, 0);
  write16(out, 62, 0);

  programHeader(out, 0, 1, 4, 0, IMAGE_BASE, HEADER_BYTES, HEADER_BYTES);
  for (let i = 0; i < segments.length; i++) {
    const s = segments[i]!;
    const flen = s.bytes !== undefined ? s.bytes.length : 0;
    programHeader(out, i + 1, 1, s.flags, s.fileOffset, s.vaddr, flen, s.memorySize);
    if (s.bytes !== undefined) {
      for (let k = 0; k < s.bytes.length; k++) out[s.fileOffset + k] = s.bytes[k]!;
    }
  }
  return out;
}

/** A copy of `image` with `length` bytes replaced at `at`. */
export function patched(image: Uint8Array, at: number, bytes: readonly number[]): Uint8Array {
  const out: Uint8Array = image.slice();
  for (let i = 0; i < bytes.length; i++) out[at + i] = bytes[i] as number;
  return out;
}

/* ---- hand-written programs ------------------------------------------- */

/** `mov eax, 231` ; `mov edi, 42` ; `syscall`. exit_group(42). */
export const EXIT_42: string = "b8e7000000bf2a0000000f05";

/** `mov rdi, [rsp]` ; `mov eax, 231` ; `syscall`. exit_group(argc). */
export const EXIT_ARGC: string = "488b3c24b8e70000000f05";

/** `mov edx, 3` ; `mov esi, 0x402000` ; `mov edi, 1` ; `mov eax, 1` ; `syscall` ; exit_group(0). */
export const WRITE_DATA: string = "ba03000000be00204000bf01000000b8010000000f05b8e700000031ff0f05";

/**
 * `mov rsi, [rsp+16]` ; `mov edi, -100` ; `xor edx, edx` ; `mov eax, 257` ; `syscall` ;
 * `mov edi, eax` ; `mov eax, 231` ; `syscall`.
 *
 * openat(AT_FDCWD, argv[1], O_RDONLY), then exit_group(fd): the exit status is the
 * descriptor when the open worked, and a signal-style negative value when it did not.
 */
export const OPEN_ARGV1: string =
  "488b742410bf9cffffff31d2b8010100000f0589c7b8e70000000f05";

/**
 * `mov rsi, [rsp+16]` ; `mov edi, -100` ; `mov edx, 1` ; `mov eax, 257` ; `syscall` ;
 * `mov edi, eax` ; `mov eax, 231` ; `syscall`.
 *
 * openat(AT_FDCWD, argv[1], O_WRONLY), then exit_group(fd): a directory the guest may only
 * read refuses this, and the status is a negative errno rather than a descriptor.
 */
export const OPEN_ARGV1_WRONLY: string =
  "488b742410bf9cffffffba01000000b8010100000f0589c7b8e70000000f05";

/**
 * `mov rsi, [rsp+16]` ; `mov edi, -100` ; `xor edx, edx` ; `mov eax, 257` ; `syscall` ;
 * `test rax, rax` ; `js fault` ; `xor edi, edi` ; `mov eax, 231` ; `syscall` ; `ud2`.
 *
 * openat(AT_FDCWD, argv[1], O_RDONLY), then exit_group(0) when the descriptor is not
 * negative. A path the guest cannot reach runs `ud2`, so a caller that hands the guest an
 * unreachable path sees a fault instead of a quiet exit.
 */
export const OPEN_ARGV1_OR_UD2: string =
  "488b742410" + "bf9cffffff" + "31d2" + "b801010000" + "0f05" + "4885c0" + "7809" + "31ff" + "b8e7000000" + "0f05" + "0f0b";

/** `mov eax, 39` ; `syscall` ; exit_group(0). getpid, which the leaf filter refuses. */
export const GETPID: string = "b8270000000f05b8e700000031ff0f05";

/** `mov eax, [0]` ; exit_group(0). A read through the null page. */
export const READ_NULL: string = "8b042500000000b8e700000031ff0f05";

/** `mov byte [0x401000], 0` ; exit_group(0). A write into the code segment. */
export const WRITE_CODE: string = "c604250010400000b8e700000031ff0f05";

/** `mov rax, rsp` ; `sub rax, 65552` ; `mov byte [rax], 0` ; exit_group(0). */
export const HIT_STACK_GUARD: string = "4889e0482d10000100c60000b8e700000031ff0f05";

/** `mov eax, 1` ; `syscall` ; exit_group(0). write with no argument set up. */
export const WRITE_BAD_POINTER: string = "b8010000000f05b8e700000031ff0f05";

/**
 * The loop under observation, for the hardware breakpoint and watchpoint tests.
 *
 *   offset 0  `xor ecx, ecx`                         31 c9
 *   offset 2  `inc ecx`                              ff c1
 *   offset 4  `mov byte [0x402000], cl`              88 0c 25 00 20 40 00
 *   offset 11 `cmp ecx, 3`                           83 f9 03
 *   offset 14 `jl -14` (back to offset 2)            7c f2
 *   offset 16 `mov edi, ecx`                         89 cf
 *   offset 18 `mov eax, 231` ; `syscall`             b8 e7 00 00 00 0f 05
 *
 * The body runs three times, so offset 2 is entered three times and the store at 4 runs
 * three times. The status is `exit_group(3)`.
 */
export const LOOP_STORE: string = "31c9ffc1880c250020400083f9037cf289cfb8e70000000f05";

/** `mov byte [0x402000], 1` ; exit_group(0). One write into a writable data segment. */
export const STORE_DATA_BYTE: string = "c604250020400001b8e700000031ff0f05";

/** `mov al, [0x402000]` ; exit_group(0). One read of the data segment. */
export const LOAD_DATA_BYTE: string = "8a042500204000b8e700000031ff0f05";

