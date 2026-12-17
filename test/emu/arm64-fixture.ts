/**
 * Hand-written arm64 containers and programs for the emulator backend.
 *
 * The instruction bytes in this file were authored by hand and are copied verbatim. This
 * module writes the ELF64 header and the program headers around them, and nothing here
 * assembles, relocates, or rewrites an instruction. `aarch64-linux-gnu-objdump` was used as a
 * read-only lens to check that each word decodes as the instruction the comment names.
 *
 * Image layout, page-aligned so a loader can map each segment at its linked address without
 * shifting a byte:
 *
 *   0x0000  ELF header and three program headers   (R,   vaddr 0x400000)
 *   0x1000  the code segment                       (RX,  vaddr 0x401000)
 *   0x2000  the data segment                       (R or RW, vaddr 0x402000)
 *
 * Every program is a Linux `ET_EXEC` image for `EM_AARCH64` (183), so a static loader such
 * as `qemu-aarch64` can run it on an x86-64 host.
 */

export const IMAGE_BASE: number = 0x400000;
export const CODE_VA: number = 0x401000;
export const DATA_VA: number = 0x402000;
export const HEADER_BYTES: number = 0x200;
export const CODE_OFFSET: number = 0x1000;
export const DATA_OFFSET: number = 0x2000;
export const EM_AARCH64: number = 183;

function write16(out: Uint8Array, at: number, value: number): void {
  out[at] = value & 0xff;
  out[at + 1] = (value >> 8) & 0xff;
}

function write32(out: Uint8Array, at: number, value: number): void {
  let v: bigint = BigInt(value);
  for (let i = 0; i < 4; i++) {
    out[at + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

function write64(out: Uint8Array, at: number, value: number): void {
  let v: bigint = BigInt(value);
  for (let i = 0; i < 8; i++) {
    out[at + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

/** Spaced or unspaced hex to bytes. */
export function hexBytes(hex: string): Uint8Array {
  const clean: string = hex.replace(/\s+/g, "");
  if (clean.length % 2 !== 0) throw new Error("hex is not a whole number of bytes");
  const out: Uint8Array = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i++) {
    const byte: number = Number.parseInt(clean.slice(i * 2, i * 2 + 2), 16);
    if (Number.isNaN(byte)) throw new Error("hex has a non-hex digit");
    out[i] = byte;
  }
  return out;
}

export function bytesHex(bytes: Uint8Array): string {
  let out: string = "";
  for (const byte of bytes) out += byte.toString(16).padStart(2, "0");
  return out;
}

/** One program header: type, flags, file offset, virtual address, sizes, alignment. */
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

export type ArmImageOptions = {
  /** Hand-written code bytes, as spaced or unspaced hex. */
  codeHex: string;
  /** Hand-written data bytes, copied into the data segment. */
  dataHex?: string;
  /** Map the data segment writable, so a program can store into it. */
  dataWrite?: boolean;
  /** Entry point, defaulting to the first code byte. */
  entry?: number;
};

/** Bytes for one whole static aarch64 executable at the fixed addresses above. */
export function arm64Elf(options: ArmImageOptions): Uint8Array {
  const code: Uint8Array = hexBytes(options.codeHex);
  const data: Uint8Array = hexBytes(options.dataHex ?? "");
  const out: Uint8Array = new Uint8Array(Math.max(DATA_OFFSET + data.length, CODE_OFFSET + code.length));

  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = 2; /* ELFCLASS64 */
  out[5] = 1; /* ELFDATA2LSB */
  out[6] = 1; /* EV_CURRENT */
  write16(out, 16, 2); /* ET_EXEC */
  write16(out, 18, EM_AARCH64);
  write32(out, 20, 1);
  write64(out, 24, options.entry ?? CODE_VA);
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
  programHeader(out, 1, 1, 5, CODE_OFFSET, CODE_VA, code.length, code.length);
  programHeader(out, 2, 1, options.dataWrite === true ? 6 : 4, DATA_OFFSET, DATA_VA, data.length, data.length);

  for (let i = 0; i < code.length; i++) out[CODE_OFFSET + i] = code[i] as number;
  for (let i = 0; i < data.length; i++) out[DATA_OFFSET + i] = data[i] as number;
  return out;
}

/* ---- hand-written leaves -------------------------------------------------- */

/**
 * `mov x0, x1` ; `ret`. Returns the length it was given.
 *
 *   0000: e0 03 01 aa   mov x0, x1
 *   0004: c0 03 5f d6   ret
 */
export const LENGTH_LEAF: string = "e00301aa c0035fd6";

/**
 * Counts the bytes equal to 0x0a in `[x0, x0 + x1)` and returns the count in `x0`.
 *
 *   0000: 02 00 80 d2   mov  x2, #0
 *   0004: e1 00 00 b4   cbz  x1, 0x20
 *   0008: 03 14 40 38   ldrb w3, [x0], #1
 *   000c: 7f 28 00 71   cmp  w3, #0x0a
 *   0010: 41 00 00 54   b.ne 0x18
 *   0014: 42 04 00 91   add  x2, x2, #1
 *   0018: 21 04 00 f1   subs x1, x1, #1
 *   001c: 61 ff ff 54   b.ne 0x08
 *   0020: e0 03 02 aa   mov  x0, x2
 *   0024: c0 03 5f d6   ret
 */
export const COUNT_NEWLINES_LEAF: string =
  "020080d2 e10000b4 03144038 7f280071 41000054 42040091 210400f1 61ffff54 e00302aa c0035fd6";

/**
 * Writes `hello` into the buffer at `x0` and returns 5.
 *
 *   0000: 03 ad 8c 52   mov  w3, #0x6568
 *   0004: 83 8d ad 72   movk w3, #0x6c6c, lsl #16
 *   0008: 03 00 00 b9   str  w3, [x0]
 *   000c: e4 0d 80 52   mov  w4, #0x6f
 *   0010: 04 10 00 39   strb w4, [x0, #4]
 *   0014: a0 00 80 d2   mov  x0, #5
 *   0018: c0 03 5f d6   ret
 */
export const WRITE_HELLO_LEAF: string = "03ad8c52 838dad72 030000b9 e40d8052 04100039 a00080d2 c0035fd6";

/** `b .`, which never returns. A leaf that has to be stopped by a limit. */
export const SPIN_LEAF: string = "00000014";

/** `svc #0`, which no leaf backend answers. A leaf that has to be refused. */
export const SVC_LEAF: string = "010000d4";

/* ---- hand-written driver for a leaf inside an ELF ------------------------- */

/**
 * The code in front of every wrapped leaf. The kernel gives a static ELF no registers, so
 * this driver loads `x0` with the data segment and `x1` with its length, calls the leaf,
 * and exits with the leaf's result. The status byte is the low 8 bits of `x0`, the same
 * value a shell would report.
 *
 * At offset 0x18 the leaf bytes follow, copied verbatim. Two words in this driver depend on
 * the program it carries, the length at offset 0x08 and the call displacement at 0x0c, so
 * each wrapped program below spells its own copy out by hand instead of computing them.
 *
 *   0000: 00 00 84 d2   movz x0, #0x2000
 *   0004: 00 08 a0 f2   movk x0, #0x40, lsl #16      -> x0 = 0x402000, the data segment
 *   0008: <length>      movz x1, #length
 *   000c: <call>        bl   0x18                     -> the leaf
 *   0010: a8 0b 80 d2   movz x8, #93
 *   0014: 01 00 00 d4   svc  #0                       -> exit_group(x0)
 */
export const DRIVER_PREFIX: string = "000084d2 0008a0f2";
export const DRIVER_TAIL: string = "a80b80d2 010000d4";

/** `movz x1, #10` and `bl 0x18`: the driver words for a 10-byte data segment. */
export const LENGTH_10: string = "410180d2 03000094";

/** `movz x1, #5` and `bl 0x18`: the driver words for a 5-byte data segment. */
export const LENGTH_5: string = "a10080d2 03000094";

/**
 * A static program that runs one leaf over a fixed data segment. The leaf bytes are the
 * same ones the Unicorn backend runs directly, so both backends execute identical code.
 */
export type WrappedLeaf = {
  codeHex: string;
  dataHex: string;
  dataWrite: boolean;
};

/** The three leaves, wrapped for `qemu-aarch64`, over the input `a\nbb\nccc\n`. */
export const WRAPPED_LENGTH: WrappedLeaf = {
  codeHex: DRIVER_PREFIX + " " + LENGTH_10 + " " + DRIVER_TAIL + " " + LENGTH_LEAF,
  dataHex: "61 0a 62 62 0a 63 63 63 0a 64",
  dataWrite: false,
};

export const WRAPPED_COUNT: WrappedLeaf = {
  codeHex: DRIVER_PREFIX + " " + LENGTH_10 + " " + DRIVER_TAIL + " " + COUNT_NEWLINES_LEAF,
  dataHex: "61 0a 62 62 0a 63 63 63 0a 64",
  dataWrite: false,
};

export const WRAPPED_WRITE: WrappedLeaf = {
  codeHex: DRIVER_PREFIX + " " + LENGTH_5 + " " + DRIVER_TAIL + " " + WRITE_HELLO_LEAF,
  dataHex: "0000000000",
  dataWrite: true,
};

/**
 * A static hello: `write(1, "hello\n", 6)` then `exit_group(0)`. The message lives in the
 * read-only data segment at 0x402000, and the two `movz`/`movk` pairs load its address and
 * the descriptor without a relocation.
 *
 *   0000: 20 00 80 d2   mov  x0, #1
 *   0004: 01 00 84 d2   mov  x1, #0x2000
 *   0008: 01 08 a0 f2   movk x1, #0x40, lsl #16
 *   000c: c2 00 80 d2   mov  x2, #6
 *   0010: 08 08 80 d2   mov  x8, #64
 *   0014: 01 00 00 d4   svc  #0
 *   0018: 00 00 80 d2   mov  x0, #0
 *   001c: a8 0b 80 d2   mov  x8, #93
 *   0020: 01 00 00 d4   svc  #0
 */
export const HELLO_CODE: string =
  "200080d2 010084d2 0108a0f2 c20080d2 080880d2 010000d4 000080d2 a80b80d2 010000d4";

export const HELLO_MESSAGE: string = "hello\n";

/** The input the leaves are given, as bytes. */
export const LEAF_INPUT: string = "a\nbb\nccc\nd";
