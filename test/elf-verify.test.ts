/**
 * The whole-image ELF64 verifier.
 *
 * The fixture is hand-written: the instruction bytes are literals, and the ELF header and
 * program headers are written around them here, the way a hand-authored image carries its
 * own header. Nothing in this file is assembled or produced by a compiler.
 *
 * Every positive fixture is paired with negatives that change exactly one property, so a
 * refusal names the check that caught it rather than some later consequence.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { chmodSync, mkdirSync, mkdtempSync, readFileSync, truncateSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";

import { checkReceipt, digestBytes, digestText, sealReceipt, type Receipt, type SealedReceipt } from "../src/receipt/receipt.ts";
import { KEY_FILE, ROOT, readHexFile, runCli } from "./harness.ts";
import {
  ARM64_PIE_ENVELOPE_BYTES,
  ARM64_PIE_ENVELOPE_SHA256,
  ENVELOPE_BYTES,
  ENVELOPE_HEX,
  ENVELOPE_SHA256,
  LEAF_VA,
  MAX_ELF_RANGES,
  NONE_ENVELOPE_DIGEST,
  PIE_ENVELOPE_BYTES,
  PIE_ENVELOPE_HEX,
  PIE_ENVELOPE_SHA256,
  PIE_ENVELOPE_VA,
  PIE_LEAF_VA,
  inspectImageEnvelope,
  verifyElf,
  type AuthoredRange,
  type CatalogRange,
  type ElfVerifyResult,
  type SyscallSpan,
} from "../src/verify/elf.ts";
import { AARCH64_ARCH, X86_64_ARCH } from "../src/arch/descriptor.ts";
import { deriveAllowedSyscalls, syscallPolicy } from "../src/verify/syscalls.ts";

/*
 * The v1 envelope, written out independently of the verifier's own constant so a wrong
 * pin in either place shows up as a failure. 141 bytes: read(0, 0x402000, 4096), call the
 * leaf at 0x401100, print rax in decimal and a newline, exit_group(0).
 */
const ENVELOPE: string =
  "31c0" +
  "31ff" +
  "be00204000" +
  "ba00100000" +
  "0f05" +
  "4889c6" +
  "4885c0" +
  "7902" +
  "31f6" +
  "bf00204000" +
  "e8dc000000" +
  "4889c3" +
  "4531c0" +
  "4885db" +
  "7909" +
  "48f7db" +
  "41b801000000" +
  "bf00384000" +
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

/** `xor eax, eax` ; `ret`. A hand-authored leaf. */
const LEAF: string = "31c0c3";

/** The bytes of `catalog/sys/x86_64/exit@0.0.0`: `mov eax, 231` ; `syscall` ; `jmp -9`. */
const CATALOG_EXIT: string = "b8e70000000f05ebf7";

/** The bytes of `catalog/sys/x86_64/read@0.0.0`: `xor eax,eax` ; `syscall` ; `ret`, syscall at +2. */
const CATALOG_READ: string = "31c00f05c3";

/** The digest the shipped `sys/exit` bundle seals itself with, read from its manifest. */
const EXIT_BUNDLE_DIGEST: string = (JSON.parse(
  readFileSync(new URL("../catalog/sys/x86_64/exit@0.0.0/manifest.json", import.meta.url), "utf8"),
) as { bundle_digest: string }).bundle_digest;

const HEADER_BYTES: number = 0x120;
const CODE_OFFSET: number = 0x1000;
const CODE_VA: number = 0x401000;
const CODE_SIZE: number = 0x400;
const DATA_OFFSET: number = 0x2000;
const DATA_VA: number = 0x402000;
const DATA_SIZE: number = 0x2000;
const DATA_FILE_SIZE: number = 0x1000;

const LEAF_RANGE_OFFSET: number = 0x1100;
const LEAF_CAPACITY: number = 0x80;
const LEAF_USED: number = 3;
const CATALOG_OFFSET: number = 0x1180;
const CATALOG_CAPACITY: number = 0x10;
const CATALOG_USED: number = 9;

function parseHex(hex: string): number[] {
  const clean = hex.replace(/\s+/g, "");
  const out: number[] = [];
  for (let i = 0; i < clean.length; i += 2) {
    out.push(parseInt(clean.slice(i, i + 2), 16));
  }
  return out;
}

function cc(count: number): string {
  let out = "";
  for (let i = 0; i < count; i++) {
    out += "cc";
  }
  return out;
}

/** The RX payload: envelope, trap padding, leaf, trap padding, catalog range, padding. */
function codeHex(
  options: { leafHex?: string; leafUsed?: number; leafHexLength?: number; catalogHex?: string } = {},
): string {
  const leafHex = options.leafHex ?? LEAF;
  const leafUsed = options.leafHexLength ?? options.leafUsed ?? parseHex(leafHex).length;
  const catalogHex = options.catalogHex ?? CATALOG_EXIT;
  const envelope = parseHex(ENVELOPE).length;
  return (
    ENVELOPE +
    cc(LEAF_RANGE_OFFSET - CODE_OFFSET - envelope) +
    leafHex +
    cc(LEAF_CAPACITY - leafUsed) +
    catalogHex +
    cc(CATALOG_CAPACITY - parseHex(catalogHex).length) +
    cc(CODE_SIZE - (CATALOG_OFFSET - CODE_OFFSET) - CATALOG_CAPACITY)
  );
}

/** The RX payload with no envelope: each part at its file offset, 0xcc everywhere else. */
function standalonePayload(parts: readonly (readonly [number, string])[]): string {
  const sorted = parts.slice().sort((a, b) => a[0] - b[0]);
  let at = CODE_OFFSET;
  let out = "";
  for (const [off, hex] of sorted) {
    out += cc(off - at);
    out += hex;
    at = off + parseHex(hex).length;
  }
  return out + cc(CODE_SIZE - (at - CODE_OFFSET));
}

/** A 32-bit little-endian immediate, as hex. */
function le32(value: number): string {
  let out = "";
  let v = value;
  for (let i = 0; i < 4; i++) {
    out += (v & 0xff).toString(16).padStart(2, "0");
    v = Math.floor(v / 256);
  }
  return out;
}

/** `call rel32` at `fromVa`, reaching `toVa`. */
function callHex(fromVa: number, toVa: number): string {
  return "e8" + le32(toVa - (fromVa + 5));
}

/** Address of the read bundle's `syscall` inside the catalog range. */
const CATALOG_READ_SITE: number = CODE_VA + (CATALOG_OFFSET - CODE_OFFSET) + 2;

function write16(out: Uint8Array, at: number, value: number): void {
  out[at] = value & 0xff;
  out[at + 1] = (value >> 8) & 0xff;
}

function write32(out: Uint8Array, at: number, value: number): void {
  let v = value;
  for (let i = 0; i < 4; i++) {
    out[at + i] = v & 0xff;
    v = Math.floor(v / 256);
  }
}

function write64(out: Uint8Array, at: number, value: number): void {
  write32(out, at, value % 4294967296);
  write32(out, at + 4, Math.floor(value / 4294967296));
}

/** A program header: type, flags, offset, vaddr, filesz, memsz. The other fields are zero. */
function writeProgramHeader(
  out: Uint8Array,
  index: number,
  type: number,
  flags: number,
  offset: number,
  vaddr: number,
  fileSize: number,
  memorySize: number,
): void {
  const at = 64 + index * 56;
  write32(out, at, type);
  write32(out, at + 4, flags);
  write64(out, at + 8, offset);
  write64(out, at + 16, vaddr);
  write64(out, at + 24, vaddr);
  write64(out, at + 32, fileSize);
  write64(out, at + 40, memorySize);
  write64(out, at + 48, 0x1000);
}

type ImageShape = {
  /** Replace the RX payload. */
  codeHex?: string;
  /** e_entry, defaulting to the pinned envelope. */
  entry?: number;
  /** e_type, defaulting to ET_EXEC. */
  type?: number;
  /** e_machine, defaulting to EM_X86_64. */
  machine?: number;
  /** ELF class byte, defaulting to ELFCLASS64. */
  elfClass?: number;
  /** Number of program headers written, defaulting to four. */
  phnum?: number;
  /** e_phoff, defaulting to 64. */
  phoff?: number;
  /** Leave out PT_GNU_STACK. */
  dropStack?: boolean;
  /** Give PT_GNU_STACK PF_X. */
  execStack?: boolean;
  /** Permissions of the read-write segment, defaulting to rw. */
  dataFlags?: number;
  /** Permissions of the executable segment, defaulting to rx. */
  codeFlags?: number;
  /** File size of the read-write segment, defaulting to 0. */
  dataFileSize?: number;
  /** Address of the read-write segment, defaulting to 0x402000. */
  dataVaddr?: number;
  /** File offset of the executable segment, defaulting to 0x1000. */
  codeOffset?: number;
  /** Add one SHT_RELA section header at file offset 0x200. */
  relaSection?: boolean;
};

/** A whole static ELF64 image laid out at the addresses the envelope names. */
function image(shape: ImageShape = {}): Uint8Array {
  const payload = parseHex(shape.codeHex ?? codeHex());
  const out = new Uint8Array(DATA_OFFSET + DATA_FILE_SIZE);
  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = shape.elfClass ?? 2;
  out[5] = 1;
  out[6] = 1;
  out[7] = 0;
  write16(out, 16, shape.type ?? 2);
  write16(out, 18, shape.machine ?? 62);
  write32(out, 20, 1);
  write64(out, 24, shape.entry ?? CODE_VA);
  write64(out, 32, shape.phoff ?? 64);
  write64(out, 40, shape.relaSection === true ? 0x200 : 0);
  write32(out, 48, 0);
  write16(out, 52, 64);
  write16(out, 54, 56);
  write16(out, 56, shape.phnum ?? 4);
  write16(out, 58, 64);
  write16(out, 60, shape.relaSection === true ? 1 : 0);
  write16(out, 62, 0);

  writeProgramHeader(out, 0, 1, 4, 0, 0x400000, HEADER_BYTES, HEADER_BYTES);
  writeProgramHeader(
    out,
    1,
    1,
    shape.codeFlags ?? 5,
    shape.codeOffset ?? CODE_OFFSET,
    CODE_VA,
    CODE_SIZE,
    CODE_SIZE,
  );
  writeProgramHeader(
    out,
    2,
    1,
    shape.dataFlags ?? 6,
    DATA_OFFSET,
    shape.dataVaddr ?? DATA_VA,
    shape.dataFileSize ?? DATA_FILE_SIZE,
    DATA_SIZE,
  );
  if (shape.dropStack !== true) {
    writeProgramHeader(out, 3, 0x6474e551, shape.execStack === true ? 7 : 6, 0, 0, 0, 0);
  }

  const codeAt = shape.codeOffset ?? CODE_OFFSET;
  for (let i = 0; i < payload.length; i++) {
    out[codeAt + i] = payload[i] as number;
  }

  if (shape.relaSection === true) {
    write32(out, 0x200 + 4, 4); /* SHT_RELA */
    write64(out, 0x200 + 24, 0);
    write64(out, 0x200 + 32, 0);
  }
  return out;
}

function patch(imageBytes: Uint8Array, at: number, value: number): Uint8Array {
  const out = imageBytes.slice();
  out[at] = value;
  return out;
}

function patch32(imageBytes: Uint8Array, at: number, value: number): Uint8Array {
  const out = imageBytes.slice();
  write32(out, at, value);
  return out;
}

function patch64(imageBytes: Uint8Array, at: number, value: number): Uint8Array {
  const out = imageBytes.slice();
  write64(out, at, value);
  return out;
}

const RANGES: AuthoredRange[] = [
  {
    range_id: "leaf_main",
    file_offset: LEAF_RANGE_OFFSET,
    capacity: LEAF_CAPACITY,
    used_length: LEAF_USED,
    allowed_edges: [],
  },
];

const CATALOG: CatalogRange[] = [
  {
    range_id: "catalog/sys/x86_64/exit@0.0.0",
    file_offset: CATALOG_OFFSET,
    capacity: CATALOG_CAPACITY,
    used_length: CATALOG_USED,
    verification_mode: "audited_syscall_primitive",
    side_effect_class: "syscall:exit",
  },
];

function verify(
  bytes: readonly number[],
  options: {
    ranges?: readonly AuthoredRange[];
    catalog?: readonly CatalogRange[];
    allowedSyscalls?: readonly string[];
  } = {},
): ElfVerifyResult {
  return verifyElf(bytes, {
    ranges: options.ranges ?? RANGES,
    catalog: options.catalog ?? CATALOG,
    allowedSyscalls: options.allowedSyscalls,
  });
}

function bytesOf(bytes: Uint8Array): number[] {
  const out: number[] = [];
  for (const byte of bytes) {
    out.push(byte);
  }
  return out;
}

/* ---- the positive fixtures -------------------------------------------- */

test("a hand-authored static ELF64 image verifies", () => {
  const result = verify(bytesOf(image()));

  assert.equal(result.ok, true, result.message);
  assert.equal(result.code, "verified");
  assert.equal(result.elf.entry, CODE_VA);
  assert.equal(result.elf.envelope.vaddr, CODE_VA);
  assert.equal(result.elf.envelope.sha256, result.elf.regions[0]?.sha256);
  assert.equal(result.offset, null);
  assert.equal(result.syscalls.length, 4, "three syscalls in the envelope, one in the catalog range");
  for (const site of result.syscalls) {
    assert.equal(site.allowed, true, site.span_id);
  }
});

test("the verifier accounts for every executable byte", () => {
  const result = verify(bytesOf(image()));

  assert.equal(result.ok, true, result.message);
  const regions = result.elf.regions;
  const envelope = regions.find((region) => region.kind === "envelope");
  const leaf = regions.find((region) => region.range_id === "leaf_main");
  const catalog = regions.find((region) => region.range_id === "catalog/sys/x86_64/exit@0.0.0");
  assert.equal(envelope?.capacity, 141);
  assert.equal(leaf?.kind, "authored");
  assert.equal(catalog?.kind, "catalog");
  assert.equal(catalog?.audited, true);
  assert.equal(regions.filter((region) => region.kind === "padding").length, 2);

  let total = 0;
  for (const region of regions) {
    total += region.capacity;
  }
  assert.equal(total, CODE_SIZE, "the regions and padding cover the executable segment exactly");
});

test("the pinned envelope is the one the verifier names", () => {
  assert.equal(ENVELOPE.replace(/\s+/g, ""), ENVELOPE_HEX);
  assert.equal(bytesOf(image()).length, DATA_OFFSET + DATA_FILE_SIZE);
  assert.equal(LEAF_VA, CODE_VA + 0x100);
});

/* ---- malformed containers --------------------------------------------- */

test("a truncated image is refused", () => {
  const result = verify(bytesOf(image()).slice(0, 40));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-malformed");
});

test("an empty image is refused", () => {
  const result = verify([]);

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-malformed");
});

test("a wrong magic is refused", () => {
  const result = verify(bytesOf(patch(image(), 1, 0x46)));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-malformed");
  assert.equal(result.offset, 0);
});

test("a 32-bit class is refused", () => {
  const result = verify(bytesOf(image({ elfClass: 1 })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-malformed");
  assert.equal(result.offset, 4);
});

test("a wrong machine is refused", () => {
  const result = verify(bytesOf(image({ machine: 3 })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-machine");
  assert.equal(result.offset, 18);
});

test("an ET_DYN image carrying the fixed-address ET_EXEC envelope is refused", () => {
  const result = verify(bytesOf(image({ type: 3 })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-envelope");
});

test("an unknown object type is refused", () => {
  const result = verify(bytesOf(image({ type: 1 })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-type");
});

test("a program header table past the end of the image is refused", () => {
  const result = verify(bytesOf(image({ phoff: 0x4000 })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-malformed");
});

test("no program headers is refused", () => {
  const result = verify(bytesOf(image({ phnum: 0 })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-malformed");
});

test("an absurd program header count is refused", () => {
  const result = verify(bytesOf(image({ phnum: 0xffff })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-malformed");
});

/* ---- segment policy ---------------------------------------------------- */

test("a writable and executable segment is refused", () => {
  const result = verify(bytesOf(image({ dataFlags: 7 })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-wx");
});

test("an unreadable segment is refused", () => {
  const result = verify(bytesOf(image({ dataFlags: 2 })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-wx");
});

test("a PT_INTERP request is refused", () => {
  const result = verify(bytesOf(patch32(image(), 64 + 3 * 56, 3)));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-interpreter");
});

test("a PT_DYNAMIC section is refused", () => {
  const result = verify(bytesOf(patch32(image(), 64 + 3 * 56, 2)));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-dynamic");
});

test("a relocation section is refused", () => {
  const result = verify(bytesOf(image({ relaSection: true })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-relocation");
});

test("a missing PT_GNU_STACK is refused", () => {
  const result = verify(bytesOf(image({ dropStack: true, phnum: 3 })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-stack");
});

test("an executable stack is refused", () => {
  const result = verify(bytesOf(image({ execStack: true })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-stack");
});

test("a segment past the end of the file is refused", () => {
  const result = verify(bytesOf(image({ dataFileSize: 0x2000 })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-layout");
});

test("overlapping segments are refused", () => {
  const result = verify(bytesOf(image({ dataVaddr: CODE_VA })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-segment-overlap");
});

test("an unaligned segment is refused", () => {
  const result = verify(bytesOf(image({ codeOffset: 0x1004 })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-segment-unaligned");
});

/* ---- envelope and entry ------------------------------------------------ */

test("an image entered anywhere but the envelope is refused", () => {
  const result = verify(bytesOf(image({ entry: LEAF_VA })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-entry");
  assert.equal(result.offset, 24);
});

test("a changed envelope byte is refused", () => {
  const bytes = image();
  bytes[CODE_OFFSET + 3] = 0x00;
  const result = verify(bytesOf(bytes));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-envelope");
  assert.equal(result.offset, CODE_OFFSET + 3);
});

test("an executable segment that does not start at the envelope is refused", () => {
  const bytes = image();
  /* Point the executable segment at a free page, leaving its bytes alone. */
  const moved = patch64(bytes, 64 + 56 + 16, 0x404000);
  const result = verify(bytesOf(moved));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-envelope");
});

/* ---- executable coverage ----------------------------------------------- */

test("an uncovered executable gap byte is refused", () => {
  /* 0x1090 sits between the envelope and the leaf range. */
  const result = verify(bytesOf(patch(image(), 0x1090, 0x90)));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-coverage");
  assert.equal(result.offset, 0x1090);
});

test("a non-cc byte in a range's padding is refused", () => {
  /* The leaf holds three bytes; 0x1103 is its first padding byte. */
  const result = verify(bytesOf(patch(image(), 0x1103, 0x90)));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-padding");
  assert.equal(result.offset, 0x1103);
});

test("inline data inside an authored range is refused", () => {
  /* 0x0e is not a 64-bit instruction, so the sweep cannot frame the range. */
  const result = verify(bytesOf(image({ codeHex: codeHex({ leafHex: "0ec3" }) })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-inline-data");
});

test("a raw syscall inside an authored range is refused", () => {
  const result = verify(bytesOf(image({ codeHex: codeHex({ leafHex: "0f05c3" }) })));

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-syscall");
  assert.equal(result.offset, LEAF_RANGE_OFFSET);
});

test("a raw syscall in a catalog range that is not audited is refused", () => {
  const notAudited: CatalogRange[] = [
    {
      range_id: "catalog/sys/x86_64/exit@0.0.0",
      file_offset: CATALOG_OFFSET,
      capacity: CATALOG_CAPACITY,
      used_length: CATALOG_USED,
      verification_mode: "self_verified",
      side_effect_class: "pure",
    },
  ];
  const result = verify(bytesOf(image()), { catalog: notAudited });

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-syscall");
  assert.equal(result.offset, CATALOG_OFFSET + 5);
});

test("an audited catalog range with a non-syscall side effect cannot issue one", () => {
  const wrongClass: CatalogRange[] = [
    {
      range_id: "catalog/sys/x86_64/exit@0.0.0",
      file_offset: CATALOG_OFFSET,
      capacity: CATALOG_CAPACITY,
      used_length: CATALOG_USED,
      verification_mode: "audited_syscall_primitive",
      side_effect_class: "mem_write",
    },
  ];
  const result = verify(bytesOf(image()), { catalog: wrongClass });

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-syscall");
});

/* ---- range policy ------------------------------------------------------ */

test("a range outside the executable segment is refused", () => {
  const outside: AuthoredRange[] = [
    { range_id: "leaf_main", file_offset: 0x1500, capacity: 64, used_length: 3, allowed_edges: [] },
  ];
  const result = verify(bytesOf(image()), { ranges: outside });

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-region");
});

test("overlapping ranges are refused", () => {
  const overlapping: AuthoredRange[] = [
    ...RANGES,
    { range_id: "second", file_offset: 0x1102, capacity: 16, used_length: 1, allowed_edges: [] },
  ];
  const result = verify(bytesOf(image()), { ranges: overlapping });

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-region");
});

test("a range declared twice is refused", () => {
  const twice: AuthoredRange[] = [...RANGES, { ...(RANGES[0] as AuthoredRange), file_offset: 0x1300 }];
  const result = verify(bytesOf(image()), { ranges: twice });

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-region");
});

test("a placed range the range table and the catalog list both name verifies once", () => {
  // The shape `zero catalog place` publishes: the receipt records the pin on the range, and
  // the catalog list carries the contract facts for the same slot.
  const placed = {
    range_id: "catalog/sys/x86_64/exit@0.0.0",
    file_offset: CATALOG_OFFSET,
    capacity: CATALOG_CAPACITY,
    used_length: CATALOG_USED,
    allowed_edges: [],
  };
  const result = verify(bytesOf(image()), { ranges: [...RANGES, placed] });

  assert.equal(result.ok, true, JSON.stringify(result));
  assert.equal(result.code, "verified");
  const regions = result.elf.regions.filter((region) => region.range_id === placed.range_id);
  assert.equal(regions.length, 1, "the placement is one region, not one per list");
  assert.equal(regions[0]?.kind, "catalog");
});

test("a placed range whose two records disagree is refused", () => {
  const placed = {
    range_id: "catalog/sys/x86_64/exit@0.0.0",
    file_offset: CATALOG_OFFSET,
    capacity: CATALOG_CAPACITY,
    used_length: CATALOG_USED - 1,
    allowed_edges: [],
  };
  const result = verify(bytesOf(image()), { ranges: [...RANGES, placed] });

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-region");
});

test("a catalog list that names one range twice is refused", () => {
  const twice: CatalogRange[] = [...CATALOG, { ...(CATALOG[0] as CatalogRange), file_offset: 0x1190 }];
  const result = verify(bytesOf(image()), { catalog: twice });

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-region");
});

test("a range with no capacity is refused", () => {
  const empty: AuthoredRange[] = [
    { range_id: "leaf_main", file_offset: LEAF_RANGE_OFFSET, capacity: 0, used_length: 0, allowed_edges: [] },
  ];
  const result = verify(bytesOf(image()), { ranges: empty });

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-region");
});

test("a used length past the capacity is refused", () => {
  const over: AuthoredRange[] = [
    { range_id: "leaf_main", file_offset: LEAF_RANGE_OFFSET, capacity: 16, used_length: 17, allowed_edges: [] },
  ];
  const result = verify(bytesOf(image()), { ranges: over });

  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-region");
});

test("an edge into a range's trap padding is refused", () => {
  const badEdge: AuthoredRange[] = [
    { range_id: "leaf_main", file_offset: LEAF_RANGE_OFFSET, capacity: LEAF_CAPACITY, used_length: LEAF_USED, allowed_edges: [5] },
  ];
  const result = verify(bytesOf(image()), { ranges: badEdge });

  assert.equal(result.ok, false);
  assert.equal(result.code, "edge-into-trap");
});

/* ---- the command ------------------------------------------------------- */

function projectDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-elf-"));
  mkdirSync(join(dir, "tests"));
  const ranges = [
    {
      range_id: "leaf_main",
      file_offset: LEAF_RANGE_OFFSET,
      capacity: LEAF_CAPACITY,
      used_length: LEAF_USED,
      allowed_edges: [],
    },
  ];
  const catalog_ranges = [
    {
      range_id: "catalog/sys/x86_64/exit@0.0.0",
      file_offset: CATALOG_OFFSET,
      capacity: CATALOG_CAPACITY,
      used_length: CATALOG_USED,
      verification_mode: "audited_syscall_primitive",
      side_effect_class: "syscall:exit",
    },
  ];
  const spec = {
    schema: "zerolang-project-v1",
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    ranges,
    catalog_ranges,
  };
  writeFileSync(join(dir, "project.json"), JSON.stringify(spec, null, 2));
  writeFileSync(join(dir, "intent.md"), "# Intent\n\nPrint zero.\n");
  writeFileSync(join(dir, "tests", "public.json"), '{ "cases": [] }\n');
  writeFileSync(join(dir, "app"), image());
  return dir;
}

test("verify-elf verifies a project image", () => {
  const dir = projectDir();
  const result = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir, "--json"]);

  assert.equal(result.status, 0, result.stdout + result.stderr);
  assert.equal(result.stderr, "");
  const report = JSON.parse(result.stdout) as ElfVerifyResult;
  assert.equal(report.ok, true);
  assert.equal(report.code, "verified");
  assert.equal(report.elf.regions.length >= 3, true);
});

test("verify-elf accepts the pingpong example's authored syscalls under its own project", () => {
  const dir = mkdtempSync(join(tmpdir(), "zl-pingpong-"));
  const elf = join(dir, "pingpong");
  const packed = runCli([
    "pack",
    "--file",
    "examples/pingpong/src/x86_64/pingpong.hex",
    "--out",
    elf,
    "--executable",
  ]);
  assert.equal(packed.status, 0, packed.stdout + packed.stderr);

  const result = runCli([
    "verify-elf",
    "--elf",
    elf,
    "--project",
    "examples/pingpong",
    "--layout",
    "standalone",
    "--require-guard-gaps",
    "--json",
  ]);

  assert.equal(result.status, 0, result.stdout + result.stderr);
  const report = JSON.parse(result.stdout) as ElfVerifyResult;
  assert.equal(report.code, "verified");
  assert.equal(
    report.syscalls.some((site) => site.span_kind === "authored" && site.allowed === true),
    true,
  );
});

test("a project with no catalog placements fails the image as elf-coverage", () => {
  const dir = projectDir();
  // The same image with its placements in place verifies; taking them out of the project
  // file leaves the catalog bytes uncovered, which is what a lost `catalog_ranges` list
  // costs. A write and a rollback keep that list, so this is the shape of the refusal they
  // must not cause.
  const spec = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as Record<string, unknown>;
  delete spec.catalog_ranges;
  writeFileSync(join(dir, "project.json"), JSON.stringify(spec, null, 2) + "\n");

  const result = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as ElfVerifyResult;
  assert.equal(report.ok, false);
  assert.equal(report.code, "elf-coverage");
});

test("verify-elf names the ELF refusal and exits 1", () => {
  const dir = projectDir();
  writeFileSync(join(dir, "app"), patch(image(), 0x1090, 0x90));
  const result = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);

  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as ElfVerifyResult;
  assert.equal(report.ok, false);
  assert.equal(report.code, "elf-coverage");
});

test("verify-elf requires an input path and refuses missing standalone or envelope arguments", () => {
  const noElf = runCli(["verify-elf"]);
  assert.equal(noElf.status, 2);
  assert.match(noElf.stderr, /--elf/);

  const envNoProject = runCli(["verify-elf", "--elf", "test/fixtures/missing.elf", "--layout", "envelope"]);
  assert.equal(envNoProject.status, 2);
  assert.match(envNoProject.stderr, /--project/);

  const missingStandalone = runCli(["verify-elf", "--elf", "test/fixtures/missing.elf"]);
  assert.equal(missingStandalone.status, 2);
  assert.match(missingStandalone.stderr, /cannot read/);
});

test("verify-elf refuses an unreadable image", () => {
  const result = runCli(["verify-elf", "--elf", "/nonexistent/image.elf", "--project", "/nonexistent/project"]);

  assert.equal(result.status, 2);
  assert.match(result.stderr, /cannot read/);
});

test("verify-elf refuses a missing project", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-elf-"));
  writeFileSync(join(dir, "image.elf"), image());
  const result = runCli(["verify-elf", "--elf", join(dir, "image.elf"), "--project", join(dir, "nope")]);

  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as { ok: boolean; code: string };
  assert.equal(report.ok, false);
  assert.equal(report.code, "project-missing");
});

/**
 * The project file `zero catalog place` leaves behind: the range holds the bundle's bytes
 * and its pin, and `catalog_ranges` carries the contract facts `verify-elf` reads. The
 * placed range is in both lists, which is the shape the command publishes.
 */
function placedProjectDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-elf-"));
  mkdirSync(join(dir, "tests"));
  const ranges = [
    {
      range_id: "leaf_main",
      file_offset: LEAF_RANGE_OFFSET,
      capacity: LEAF_CAPACITY,
      used_length: LEAF_USED,
      allowed_edges: [],
    },
    {
      range_id: "catalog/sys/x86_64/exit@0.0.0",
      file_offset: CATALOG_OFFSET,
      capacity: CATALOG_CAPACITY,
      used_length: CATALOG_USED,
      allowed_edges: [],
      catalog: {
        id: "sys/exit",
        version: "0.0.0",
        bundle_digest: EXIT_BUNDLE_DIGEST,
      },
    },
  ];
  const catalog_ranges = [
    {
      range_id: "catalog/sys/x86_64/exit@0.0.0",
      file_offset: CATALOG_OFFSET,
      capacity: CATALOG_CAPACITY,
      used_length: CATALOG_USED,
      verification_mode: "audited_syscall_primitive",
      side_effect_class: "syscall:exit",
    },
  ];
  const spec = {
    schema: "zerolang-project-v1",
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    ranges,
    catalog_ranges,
  };
  writeFileSync(join(dir, "project.json"), JSON.stringify(spec, null, 2));
  writeFileSync(join(dir, "intent.md"), "# Intent\n\nPrint zero.\n");
  writeFileSync(join(dir, "tests", "public.json"), '{ "cases": [] }\n');
  writeFileSync(join(dir, "app"), image());
  return dir;
}

test("verify-elf verifies a placed range that the range table and the catalog list both name", () => {
  const dir = placedProjectDir();
  const result = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);

  assert.equal(result.status, 0, result.stdout + result.stderr);
  const report = JSON.parse(result.stdout) as ElfVerifyResult;
  assert.equal(report.ok, true);
  assert.equal(report.code, "verified");
  const placed = report.elf.regions.filter((region) => region.range_id === "catalog/sys/x86_64/exit@0.0.0");
  assert.equal(placed.length, 1, "the placement is one region, verified once as a catalog range");
  assert.equal(placed[0]?.kind, "catalog");
  assert.equal(placed[0]?.audited, true);
});

test("verify-elf refuses a placed range whose two records disagree", () => {
  const dir = placedProjectDir();
  const spec = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    ranges: { range_id: string; used_length: number }[];
  };
  // The range table claims fewer bytes than the catalog list: one of the two records is
  // describing an image the other does not have.
  const placed = spec.ranges[1] as { range_id: string; used_length: number };
  placed.used_length = CATALOG_USED - 1;
  writeFileSync(join(dir, "project.json"), JSON.stringify(spec, null, 2));

  const result = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as ElfVerifyResult;
  assert.equal(report.ok, false);
  assert.equal(report.code, "elf-region");
});

test("verify-elf refuses a malformed catalog placement list", () => {
  const dir = projectDir();
  const spec = {
    schema: "zerolang-project-v1",
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    ranges: [],
    catalog_ranges: [{ range_id: "catalog/sys/x86_64/exit@0.0.0" }],
  };
  writeFileSync(join(dir, "project.json"), JSON.stringify(spec));
  const result = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);

  assert.equal(result.status, 1);
  const report = JSON.parse(result.stdout) as { ok: boolean; code: string };
  assert.equal(report.ok, false);
  assert.equal(report.code, "project-invalid");
});

test("verify-elf refuses a range table past the bound before it resolves a catalog bundle", () => {
  const dir = projectDir();
  const spec = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as Record<string, unknown>;
  /* One range past the verifier's bound, every one of them naming a bundle the catalog does
   * not hold. The bound is the verdict, so the placement pass never runs; were it reached,
   * the first range would report the missing bundle instead. */
  const ranges: unknown[] = [];
  for (let i = 0; i < MAX_ELF_RANGES + 1; i++) {
    ranges.push({
      range_id: "catalog/sys/missing@" + String(i),
      file_offset: CATALOG_OFFSET + i * 8,
      capacity: 8,
      used_length: 3,
      allowed_edges: [],
      catalog: { id: "sys/missing", version: "0.0.0", bundle_digest: EXIT_BUNDLE_DIGEST },
    });
  }
  spec.ranges = ranges;
  writeFileSync(join(dir, "project.json"), JSON.stringify(spec));

  const result = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
  assert.equal(result.status, 1, result.stdout + result.stderr);
  const report = JSON.parse(result.stdout) as { ok: boolean; code: string; message: string };
  assert.equal(report.ok, false);
  assert.equal(report.code, "elf-region");
  assert.match(report.message, /-range bound/);
});

test("syscall and sysenter opcodes split across adjacent executable ranges are refused", () => {
  /* Range A ends with 0x0f (`mov al, 0x0f` = b0 0f); Range B starts with 0x05 (`add eax, 0` = 05 00 00 00 00). */
  const splitSyscallBytes = "b00f" + "0500000000";
  const splitSyscallImage = image({ codeHex: codeHex({ leafHex: splitSyscallBytes }) });
  const splitRanges: AuthoredRange[] = [
    { range_id: "part_a", file_offset: LEAF_RANGE_OFFSET, capacity: 2, used_length: 2, allowed_edges: [] },
    { range_id: "part_b", file_offset: LEAF_RANGE_OFFSET + 2, capacity: 5, used_length: 5, allowed_edges: [] },
  ];
  const resSyscall = verify(bytesOf(splitSyscallImage), { ranges: splitRanges });
  assert.equal(resSyscall.ok, false);
  assert.equal(resSyscall.code, "elf-syscall");
  assert.equal(resSyscall.offset, LEAF_RANGE_OFFSET + 1);

  /* Range A ends with 0x0f (`mov al, 0x0f` = b0 0f); Range B starts with 0x34 (`xor al, 0` = 34 00). */
  const splitSysenterBytes = "b00f" + "3400";
  const splitSysenterImage = image({ codeHex: codeHex({ leafHex: splitSysenterBytes }) });
  const splitSysenterRanges: AuthoredRange[] = [
    { range_id: "part_a", file_offset: LEAF_RANGE_OFFSET, capacity: 2, used_length: 2, allowed_edges: [] },
    { range_id: "part_b", file_offset: LEAF_RANGE_OFFSET + 2, capacity: 2, used_length: 2, allowed_edges: [] },
  ];
  const resSysenter = verify(bytesOf(splitSysenterImage), { ranges: splitSysenterRanges });
  assert.equal(resSysenter.ok, false);
  assert.equal(resSysenter.code, "elf-syscall");
  assert.equal(resSysenter.offset, LEAF_RANGE_OFFSET + 1);

  /* Direct syscallPolicy check: non-adjacent spans separated by a gap do not trigger a false positive. */
  const separated = syscallPolicy([
    { span_id: "a", kind: "authored", file_offset: 0x100, vaddr: 0x401100, bytes: [0xb0, 0x0f], audited: false, side_effect_class: null },
    { span_id: "b", kind: "authored", file_offset: 0x104, vaddr: 0x401104, bytes: [0x05, 0x00], audited: false, side_effect_class: null },
  ]);
  assert.equal(separated.ok, true);

  /* Ranges adjacent in the file but in different load segments are not adjacent in memory,
   * so a pair split across the boundary is not an encoding. */
  const otherSegment = syscallPolicy([
    { span_id: "seg_a", kind: "authored", file_offset: 0x100, vaddr: 0x401100, bytes: [0xb0, 0x0f], audited: false, side_effect_class: null },
    { span_id: "seg_b", kind: "authored", file_offset: 0x102, vaddr: 0x500000, bytes: [0x05, 0x00], audited: false, side_effect_class: null },
  ]);
  assert.equal(otherSegment.ok, true, JSON.stringify(otherSegment));
});

test("catalog syscall exceptions require verified catalog bundle digests", () => {
  /* Arbitrary bytes with raw syscall (`mov eax, 59; syscall; ret`) labeled as audited_syscall_primitive. */
  const forged = "b83b0000000f05c3";
  const forgedImage = image({ codeHex: codeHex({ leafHex: forged }) });
  const forgedCatalog: CatalogRange[] = [
    ...CATALOG,
    {
      range_id: "forged_execve",
      file_offset: LEAF_RANGE_OFFSET,
      capacity: LEAF_CAPACITY,
      used_length: forged.length / 2,
      verification_mode: "audited_syscall_primitive",
      side_effect_class: "syscall:exit",
    },
  ];
  const resForged = verifyElf(bytesOf(forgedImage), { ranges: [], catalog: forgedCatalog });
  assert.equal(resForged.ok, false);
  assert.equal(resForged.code, "elf-syscall");

  /* Real sys/exit bytes claimed with a mismatched side_effect_class. */
  const wrongClass: CatalogRange[] = [
    {
      range_id: "catalog/sys/x86_64/exit@0.0.0",
      file_offset: CATALOG_OFFSET,
      capacity: CATALOG_CAPACITY,
      used_length: CATALOG_USED,
      verification_mode: "audited_syscall_primitive",
      side_effect_class: "syscall:write",
    },
  ];
  const resWrongClass = verify(bytesOf(image()), { catalog: wrongClass });
  assert.equal(resWrongClass.ok, false);
  assert.equal(resWrongClass.code, "elf-syscall");

  /* Through verify-elf CLI: editing project.json cannot grant a syscall exception to forged bytes. */
  const dir = projectDir();
  writeFileSync(join(dir, "app"), forgedImage);
  const spec = {
    schema: "zerolang-project-v1",
    target: "linux-x86_64",
    abi: "zerolang-leaf-v1",
    ranges: [],
    catalog_ranges: forgedCatalog,
  };
  writeFileSync(join(dir, "project.json"), JSON.stringify(spec, null, 2));
  const cliForged = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
  assert.equal(cliForged.status, 1);
  const cliReport = JSON.parse(cliForged.stdout) as ElfVerifyResult;
  assert.equal(cliReport.ok, false);
  assert.equal(cliReport.code, "elf-syscall");

  /* Through verify-elf CLI: a placed range with a tampered bundle_digest is refused. */
  const badPinDir = placedProjectDir();
  const badSpec = JSON.parse(readFileSync(join(badPinDir, "project.json"), "utf8")) as {
    ranges: { catalog?: { bundle_digest: string } }[];
  };
  (badSpec.ranges[1] as { catalog: { bundle_digest: string } }).catalog.bundle_digest = "sha256:" + "f".repeat(64);
  writeFileSync(join(badPinDir, "project.json"), JSON.stringify(badSpec, null, 2));
  const cliBadPin = runCli(["verify-elf", "--elf", join(badPinDir, "app"), "--project", badPinDir]);
  assert.equal(cliBadPin.status, 1);
  const badPinReport = JSON.parse(cliBadPin.stdout) as { ok: boolean; code: string };
  assert.equal(badPinReport.ok, false);
  assert.equal(badPinReport.code, "catalog-digest-mismatch");
});

test("verify-elf caps oversized and non-regular ELF inputs before reading", () => {
  const dir = projectDir();
  const huge = join(dir, "huge.elf");
  writeFileSync(huge, "");
  truncateSync(huge, 128 * 1024 * 1024);

  const oversized = runCli(["verify-elf", "--elf", huge, "--project", dir]);
  assert.equal(oversized.status, 1);
  const report = JSON.parse(oversized.stdout) as { ok: boolean; code: string };
  assert.equal(report.ok, false);
  assert.equal(report.code, "elf-layout");

  if (process.platform !== "win32") {
    const fifo = join(dir, "app.fifo");
    const mk = spawnSync("mkfifo", [fifo]);
    if (mk.status === 0) {
      const fifoRes = runCli(["verify-elf", "--elf", fifo, "--project", dir]);
      assert.equal(fifoRes.status, 2);
      assert.match(fifoRes.stderr, /cannot read/);
    }
  }
});

test("padding reports cover every gap between many ranges in file order", () => {
  /* One executable page holds the envelope plus 64 small authored ranges separated by trap
     padding, and confirm every padding run is reported with exact bounds. The writable scratch
     segment stays where the envelope pin puts it, beside the page, so the executable segment
     cannot grow into it. */
  const segSize = 0x1000;
  const firstRange = 0x90;
  const stride = 0x30;
  const envelopeLen = parseHex(ENVELOPE).length;
  const buf = image();
  // Grow the image to hold the whole code page and leave the data segment in place.
  const big = new Uint8Array(0x13000);
  big.set(buf.subarray(0, 0x1000), 0);
  // Patch RX PT_LOAD (program header index 1) fileSize and memSize to segSize.
  write64(big, 64 + 56 + 32, segSize);
  write64(big, 64 + 56 + 40, segSize);
  big.fill(0xcc, CODE_OFFSET, CODE_OFFSET + segSize);
  const envBytes = parseHex(ENVELOPE);
  for (let i = 0; i < envBytes.length; i++) {
    big[CODE_OFFSET + i] = envBytes[i] as number;
  }
  const manyRanges: AuthoredRange[] = [];
  const leafBytes = parseHex(LEAF);
  for (let k = 0; k < 64; k++) {
    const off = CODE_OFFSET + firstRange + k * stride;
    for (let j = 0; j < leafBytes.length; j++) {
      big[off + j] = leafBytes[j] as number;
    }
    manyRanges.push({
      range_id: "r_" + String(k),
      file_offset: off,
      capacity: 0x10,
      used_length: leafBytes.length,
      allowed_edges: [],
    });
  }
  const res = verifyElf(bytesOf(big), { ranges: manyRanges, catalog: [] });
  assert.equal(res.ok, true, res.message);
  const paddings = res.elf.regions.filter((r) => r.kind === "padding");
  assert.equal(paddings.length, 65, "one gap before the first range, 63 between ranges, one trailing");
  assert.equal(paddings[0]?.file_offset, CODE_OFFSET + envelopeLen);
  assert.equal(paddings[0]?.capacity, firstRange - envelopeLen);
  assert.equal(paddings[64]?.file_offset, CODE_OFFSET + firstRange + 63 * stride + 0x10);
});

test("padding reporting stays linear on large range counts and refuses declared ranges past the cap", () => {
  // Build a standalone ELF with a 256 KiB RX segment (starts at file offset 0x1000, vaddr 0x401000).
  const segSize = 0x40000;
  const buf = image();
  const big = new Uint8Array(CODE_OFFSET + segSize);
  big.set(buf.subarray(0, 0x1000), 0);
  // Drop RW data segment by shrinking e_phnum from 4 to 3 (keep PHDR/LOAD0, LOAD1 RX, move PT_GNU_STACK to slot 2).
  // Copy PT_GNU_STACK (slot 3 at 64 + 3*56) over slot 2 (64 + 2*56) and set e_phnum = 3.
  big.set(buf.subarray(64 + 3 * 56, 64 + 4 * 56), 64 + 2 * 56);
  big[56] = 3;
  big[57] = 0;
  // Patch RX PT_LOAD (slot 1) fileSize and memSize to segSize.
  write64(big, 64 + 56 + 32, segSize);
  write64(big, 64 + 56 + 40, segSize);
  big.fill(0xcc, CODE_OFFSET, CODE_OFFSET + segSize);

  const leafBytes = parseHex(LEAF);
  // 2048 authored ranges spaced by 0x40 across 256 KiB -> must verify linearly with exact gaps.
  const linearCount = 2048;
  const stride = 0x40;
  const linearRanges: AuthoredRange[] = [];
  for (let k = 0; k < linearCount; k++) {
    const off = CODE_OFFSET + k * stride;
    for (let j = 0; j < leafBytes.length; j++) {
      big[off + j] = leafBytes[j] as number;
    }
    linearRanges.push({
      range_id: "r_" + String(k),
      file_offset: off,
      capacity: 0x10,
      used_length: leafBytes.length,
      allowed_edges: [],
    });
  }
  const t0 = Date.now();
  const linearRes = verifyElf(bytesOf(big), { layout: "standalone", ranges: linearRanges, catalog: [] });
  const elapsedMs = Date.now() - t0;
  assert.equal(linearRes.ok, true, linearRes.message);
  const paddings = linearRes.elf.regions.filter((r) => r.kind === "padding");
  assert.equal(paddings.length, linearCount, "one gap after each range including trailing gap");
  assert.equal(paddings[0]?.file_offset, CODE_OFFSET + 0x10);
  assert.equal(paddings[0]?.capacity, stride - 0x10);
  assert.equal(paddings[linearCount - 1]?.file_offset, CODE_OFFSET + (linearCount - 1) * stride + 0x10);
  assert.equal(
    paddings[linearCount - 1]?.capacity,
    CODE_OFFSET + segSize - (CODE_OFFSET + (linearCount - 1) * stride + 0x10),
  );
  assert.ok(elapsedMs < 2000, "linear padding report should finish quickly, took " + String(elapsedMs) + "ms");

  // Exceeding the 4096-range cap must be refused with elf-region.
  const overCapCount = 4097;
  const overCapRanges: AuthoredRange[] = [];
  for (let k = 0; k < overCapCount; k++) {
    const off = CODE_OFFSET + k * 0x20;
    for (let j = 0; j < leafBytes.length; j++) {
      big[off + j] = leafBytes[j] as number;
    }
    overCapRanges.push({
      range_id: "cap_" + String(k),
      file_offset: off,
      capacity: 0x10,
      used_length: leafBytes.length,
      allowed_edges: [],
    });
  }
  const overRes = verifyElf(bytesOf(big), { layout: "standalone", ranges: overCapRanges, catalog: [] });
  assert.equal(overRes.ok, false, "range count past cap must be refused");
  assert.equal(overRes.code, "elf-region");
});

test("syscallPolicy ignores an empty span before a nonempty span when computing offsets", () => {
  const policy = syscallPolicy([
    {
      span_id: "unused-before",
      kind: "authored",
      file_offset: 120,
      vaddr: 120,
      bytes: [],
      audited: false,
      side_effect_class: null,
    },
    {
      span_id: "nonempty-after",
      kind: "authored",
      file_offset: 160,
      vaddr: 160,
      bytes: [0x0f, 0x05, 0xc3],
      audited: false,
      side_effect_class: null,
    },
  ]);
  assert.equal(policy.ok, false);
  assert.equal(policy.code, "elf-syscall");
  assert.equal(policy.offset, 160);
  assert.equal(policy.sites.length, 1);
  assert.equal(policy.sites[0]?.file_offset, 160);
  assert.equal(policy.sites[0]?.span_id, "nonempty-after");
});

/* ---- static PIE ELF64 + pinned envelope digest + receipts -------------- */

function pieImage(options: {
  leafHex?: string;
  catalogHex?: string;
  entry?: number;
  dataMemsz?: number;
  dropData?: boolean;
  relaSection?: boolean;
} = {}): Uint8Array {
  const leaf = parseHex(options.leafHex ?? "4889f0c3"); // mov rax, rsi; ret
  const cat = parseHex(options.catalogHex ?? CATALOG_EXIT);
  const out = new Uint8Array(0x2000);
  out.fill(0xcc, 0x1000, 0x1400);
  out[0] = 0x7f;
  out[1] = 0x45;
  out[2] = 0x4c;
  out[3] = 0x46;
  out[4] = 2;
  out[5] = 1;
  out[6] = 1;
  out[7] = 0;
  write16(out, 16, 3); // ET_DYN (static PIE)
  write16(out, 18, 62); // EM_X86_64
  write32(out, 20, 1);
  write64(out, 24, options.entry ?? PIE_ENVELOPE_VA);
  write64(out, 32, 64); // e_phoff
  write64(out, 40, options.relaSection === true ? 0x200 : 0);
  write16(out, 52, 64);
  write16(out, 54, 56);
  write16(out, 56, options.dropData === true ? 3 : 4);
  write16(out, 58, 64);
  write16(out, 60, options.relaSection === true ? 1 : 0);

  writeProgramHeader(out, 0, 1, 4, 0x0, 0x0, 0x120, 0x120);
  writeProgramHeader(out, 1, 1, 5, 0x1000, PIE_ENVELOPE_VA, 0x400, 0x400);
  if (options.dropData === true) {
    writeProgramHeader(out, 2, 0x6474e551, 6, 0, 0, 0, 0);
  } else {
    writeProgramHeader(out, 2, 1, 6, 0x2000, 0x2000, 0, options.dataMemsz ?? 0x2000);
    writeProgramHeader(out, 3, 0x6474e551, 6, 0, 0, 0, 0);
  }

  for (let i = 0; i < PIE_ENVELOPE_BYTES.length; i++) {
    out[0x1000 + i] = PIE_ENVELOPE_BYTES[i] as number;
  }
  for (let i = 0; i < leaf.length; i++) {
    out[0x1100 + i] = leaf[i] as number;
  }
  for (let i = 0; i < cat.length; i++) {
    out[0x1180 + i] = cat[i] as number;
  }
  if (options.relaSection === true) {
    write32(out, 0x200 + 4, 4); // SHT_RELA
    write64(out, 0x200 + 24, 0);
    write64(out, 0x200 + 32, 0);
  }
  return out;
}

const PIE_RANGES: AuthoredRange[] = [
  {
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 0x80,
    used_length: 4,
    allowed_edges: [],
  },
];

test("a static PIE ELF64 verifies with full PF_X coverage and a real pinned envelope digest", () => {
  const bytes = pieImage();
  const result = verifyElf(bytesOf(bytes), { ranges: PIE_RANGES, catalog: CATALOG });

  assert.equal(result.ok, true, result.message);
  assert.equal(result.code, "verified");
  assert.equal(result.elf.type, 3);
  assert.equal(result.elf.entry, PIE_ENVELOPE_VA);
  assert.equal(PIE_LEAF_VA, PIE_ENVELOPE_VA + 0x100);
  assert.equal(result.elf.envelope.vaddr, PIE_ENVELOPE_VA);
  assert.equal(result.elf.envelope.file_offset, 0x1000);
  assert.equal(result.elf.envelope.bytes, PIE_ENVELOPE_BYTES.length);
  assert.equal(result.elf.envelope.sha256, PIE_ENVELOPE_SHA256);
  assert.equal(result.elf.envelope.sha256, result.elf.regions[0]?.sha256);
  assert.equal(result.syscalls.length, 4);
  for (const site of result.syscalls) {
    assert.equal(site.allowed, true, site.span_id);
  }

  let covered = 0;
  for (const region of result.elf.regions) {
    covered += region.capacity;
  }
  assert.equal(covered, 0x400, "all PF_X bytes are accounted for");
  assert.equal(PIE_ENVELOPE_HEX.length / 2, PIE_ENVELOPE_BYTES.length);
});

test("a verified static PIE ELF64 executes directly on Linux x86_64", (context) => {
  if (process.platform !== "linux" || process.arch !== "x64") {
    context.skip("direct ELF64 execution requires Linux x86_64");
    return;
  }
  const bytes = pieImage();
  const verified = verifyElf(bytesOf(bytes), { ranges: PIE_RANGES, catalog: CATALOG });
  assert.equal(verified.ok, true, verified.message);

  const dir = mkdtempSync(join(tmpdir(), "zerolang-pie-run-"));
  const bin = join(dir, "app");
  writeFileSync(bin, bytes);
  chmodSync(bin, 0o755);

  const ran = spawnSync(bin, [], { input: "hello world", encoding: "utf8", timeout: 5000 });
  assert.equal(ran.error, undefined);
  assert.equal(ran.status, 0);
  assert.equal(ran.stdout, "11\n");
});

test("altered envelope bytes in a static PIE ELF64 are refused with the real digest mismatch", () => {
  for (const delta of [0, 16, PIE_ENVELOPE_BYTES.length - 1]) {
    const altered = pieImage();
    altered[0x1000 + delta] = ((altered[0x1000 + delta] as number) ^ 0x01) & 0xff;
    const result = verifyElf(bytesOf(altered), { ranges: PIE_RANGES, catalog: CATALOG });

    assert.equal(result.ok, false);
    assert.equal(result.code, "elf-envelope");
    assert.equal(result.offset, 0x1000 + delta);
    assert.match(result.elf.envelope.sha256, /^sha256:[0-9a-f]{64}$/);
    assert.notEqual(result.elf.envelope.sha256, PIE_ENVELOPE_SHA256);
  }
});

test("static PIE ELF64 refuses uncovered PF_X bytes, missing scratch segment, and dynamic headers", () => {
  const uncovered = patch(pieImage(), 0x109a, 0x90);
  assert.equal(verifyElf(bytesOf(uncovered), { ranges: PIE_RANGES, catalog: CATALOG }).code, "elf-coverage");

  const noScratch = pieImage({ dropData: true });
  assert.equal(verifyElf(bytesOf(noScratch), { ranges: PIE_RANGES, catalog: CATALOG }).code, "elf-layout");

  const shortScratch = pieImage({ dataMemsz: 0x1000 });
  assert.equal(verifyElf(bytesOf(shortScratch), { ranges: PIE_RANGES, catalog: CATALOG }).code, "elf-layout");

  const withInterp = patch32(pieImage(), 64 + 3 * 56, 3);
  assert.equal(verifyElf(bytesOf(withInterp), { ranges: PIE_RANGES, catalog: CATALOG }).code, "elf-interpreter");

  const withDynamic = patch32(pieImage(), 64 + 3 * 56, 2);
  assert.equal(verifyElf(bytesOf(withDynamic), { ranges: PIE_RANGES, catalog: CATALOG }).code, "elf-dynamic");

  const withRela = pieImage({ relaSection: true });
  assert.equal(verifyElf(bytesOf(withRela), { ranges: PIE_RANGES, catalog: CATALOG }).code, "elf-relocation");
});

test("verifyElf exposes a syscallPolicy hook that receives verified executable spans", () => {
  const seen: SyscallSpan[] = [];
  const refused = verifyElf(bytesOf(pieImage()), {
    ranges: PIE_RANGES,
    catalog: CATALOG,
    syscallPolicy: (spans) => {
      for (const span of spans) {
        seen.push(span);
      }
      return {
        ok: false,
        code: "elf-syscall",
        message: "custom policy refused image",
        offset: 0x1010,
        bytesHex: "0f 05",
        violatedInvariant: "custom syscall policy",
        sites: [],
      };
    },
  });

  assert.equal(refused.ok, false);
  assert.equal(refused.code, "elf-syscall");
  assert.equal(refused.message, "custom policy refused image");
  assert.deepEqual(
    seen.map((s) => s.span_id),
    ["envelope", "leaf_main", "catalog/sys/x86_64/exit@0.0.0"],
  );
});

test("static PIE project receipts carry the pinned envelope digest and refuse altered envelope bytes", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-pie-proj-"));
  const created = runCli(["create", dir, "--template", "elf64-pie"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const verifiedElf = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
  assert.equal(verifiedElf.status, 0, verifiedElf.stdout + verifiedElf.stderr);
  const elfReport = JSON.parse(verifiedElf.stdout) as ElfVerifyResult;
  assert.equal(elfReport.ok, true);
  assert.equal(elfReport.elf.envelope.sha256, PIE_ENVELOPE_SHA256);

  const receiptCmd = runCli(["receipt", "--project", dir]);
  assert.equal(receiptCmd.status, 0, receiptCmd.stdout + receiptCmd.stderr);
  const receiptOut = JSON.parse(receiptCmd.stdout) as { ok: boolean; envelope_digest: string; revision: string };
  assert.equal(receiptOut.ok, true);
  assert.equal(receiptOut.envelope_digest, PIE_ENVELOPE_SHA256);

  const revHex = receiptOut.revision.slice("sha256:".length);
  const stored = JSON.parse(readFileSync(join(dir, "revisions", revHex, "receipt.json"), "utf8")) as SealedReceipt;
  assert.equal(stored.receipt.envelope_digest, PIE_ENVELOPE_SHA256);

  const key = readFileSync(KEY_FILE, "utf8").trim();
  const app = bytesOf(readFileSync(join(dir, "app")));
  const intent = readFileSync(join(dir, "intent.md"), "utf8");
  const tests = readFileSync(join(dir, "tests", "public.json"), "utf8");

  // Baseline checkReceipt passes.
  assert.equal(checkReceipt(stored, { app, intent, tests }, key).ok, true);

  // Altering an envelope byte fails checkReceipt even when re-sealed with matching app_digest.
  const alteredApp = app.slice();
  alteredApp[0x1005] = ((alteredApp[0x1005] as number) ^ 0xff) & 0xff;
  const reSealedAltered: SealedReceipt = sealReceipt(
    { ...stored.receipt, app_digest: digestBytes(alteredApp) },
    key,
  );
  const badEnvelope = checkReceipt(reSealedAltered, { app: alteredApp, intent, tests }, key);
  assert.equal(badEnvelope.ok, false);
  if (badEnvelope.ok === false) {
    assert.equal(badEnvelope.code, "envelope-mismatch");
    assert.equal(badEnvelope.field, "envelope_digest");
  }

  // Downgrading an ELF64 receipt to none:unpinned is refused.
  const unpinned: SealedReceipt = sealReceipt(
    { ...stored.receipt, envelope_digest: NONE_ENVELOPE_DIGEST },
    key,
  );
  const badUnpinned = checkReceipt(unpinned, { app, intent, tests }, key);
  assert.equal(badUnpinned.ok, false);
  if (badUnpinned.ok === false) {
    assert.equal(badUnpinned.code, "envelope-mismatch");
    assert.equal(badUnpinned.field, "envelope_digest");
  }

  // Swapping the ET_EXEC envelope digest onto a static PIE image is refused.
  const wrongPin: SealedReceipt = sealReceipt(
    { ...stored.receipt, envelope_digest: ENVELOPE_SHA256 },
    key,
  );
  const badWrongPin = checkReceipt(wrongPin, { app, intent, tests }, key);
  assert.equal(badWrongPin.ok, false);
  if (badWrongPin.ok === false) {
    assert.equal(badWrongPin.code, "envelope-mismatch");
    assert.equal(badWrongPin.field, "envelope_digest");
  }

  // An unknown envelope digest string is refused.
  const unknownPin: SealedReceipt = sealReceipt(
    { ...stored.receipt, envelope_digest: "sha256:" + "0".repeat(64) },
    key,
  );
  const badUnknown = checkReceipt(unknownPin, { app, intent, tests }, key);
  assert.equal(badUnknown.ok, false);
  if (badUnknown.ok === false) {
    assert.equal(badUnknown.code, "envelope-mismatch");
    assert.equal(badUnknown.field, "envelope_digest");
  }

  // Altering an envelope byte on disk breaks verify-elf and receipt.
  writeFileSync(join(dir, "app"), Uint8Array.from(alteredApp));
  const brokenElf = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
  assert.equal(brokenElf.status, 1);
  assert.equal((JSON.parse(brokenElf.stdout) as ElfVerifyResult).code, "elf-envelope");

  const brokenReceipt = runCli(["receipt", "--project", dir]);
  assert.equal(brokenReceipt.status, 1);
  assert.equal((JSON.parse(brokenReceipt.stdout) as { code: string }).code, "stale-base");
  void digestText;
  void (stored.receipt as Receipt);
});

test("linux-aarch64 static PIE projects pin ARM64_PIE_ENVELOPE_SHA256 and refuse tampered envelope or padding bytes", () => {
  const dir = mkdtempSync(join(tmpdir(), "zerolang-arm64-pie-"));
  const created = runCli(["create", dir, "--template", "elf64-pie-arm64"]);
  assert.equal(created.status, 0, created.stdout + created.stderr);

  const app = bytesOf(readFileSync(join(dir, "app")));
  const inspected = inspectImageEnvelope(app);
  assert.equal(inspected.ok, true);
  assert.equal(inspected.kind, "pinned");
  if (inspected.kind === "pinned") {
    assert.equal(inspected.digest, ARM64_PIE_ENVELOPE_SHA256);
    assert.equal(inspected.vaddr, 0x1000);
    assert.equal(inspected.bytes, 160);
  }

  const verifiedElf = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
  assert.equal(verifiedElf.status, 0, verifiedElf.stdout + verifiedElf.stderr);
  const elfReport = JSON.parse(verifiedElf.stdout) as ElfVerifyResult;
  assert.equal(elfReport.ok, true);
  assert.equal(elfReport.elf.envelope.sha256, ARM64_PIE_ENVELOPE_SHA256);
  assert.equal(elfReport.syscalls.length, 3);

  const receiptCmd = runCli(["receipt", "--project", dir]);
  assert.equal(receiptCmd.status, 0, receiptCmd.stdout + receiptCmd.stderr);
  const receiptOut = JSON.parse(receiptCmd.stdout) as { ok: boolean; envelope_digest: string };
  assert.equal(receiptOut.ok, true);
  assert.equal(receiptOut.envelope_digest, ARM64_PIE_ENVELOPE_SHA256);

  // Negative 1: altering a single byte of the pinned envelope is refused as elf-envelope.
  const badEnv = app.slice();
  badEnv[0x1004] = ((badEnv[0x1004] as number) ^ 0x01) & 0xff;
  const badEnvFile = join(dir, "bad-env.elf");
  writeFileSync(badEnvFile, Uint8Array.from(badEnv));
  const rBadEnv = runCli(["verify-elf", "--elf", badEnvFile, "--project", dir]);
  assert.equal(rBadEnv.status, 1);
  assert.equal((JSON.parse(rBadEnv.stdout) as ElfVerifyResult).code, "elf-envelope");

  // Negative 2: altering uncovered executable gap padding (brk #0) past the envelope is refused as elf-coverage.
  const badGap = app.slice();
  badGap[0x10a0] = 0x1f; // start of nop instead of brk #0
  const badGapFile = join(dir, "bad-gap.elf");
  writeFileSync(badGapFile, Uint8Array.from(badGap));
  const rBadGap = runCli(["verify-elf", "--elf", badGapFile, "--project", dir]);
  assert.equal(rBadGap.status, 1);
  assert.equal((JSON.parse(rBadGap.stdout) as ElfVerifyResult).code, "elf-coverage");

  // Negative 2b: altering slack padding inside leaf_main past used_length is refused as elf-padding.
  const badSlack = app.slice();
  badSlack[0x1108] = 0x1f;
  const badSlackFile = join(dir, "bad-slack.elf");
  writeFileSync(badSlackFile, Uint8Array.from(badSlack));
  const rBadSlack = runCli(["verify-elf", "--elf", badSlackFile, "--project", dir]);
  assert.equal(rBadSlack.status, 1);
  assert.equal((JSON.parse(rBadSlack.stdout) as ElfVerifyResult).code, "elf-padding");

  // Negative 3: unauthorized svc #0 inside leaf_main is refused by syscall policy.
  const badSvc = app.slice();
  badSvc[0x1100] = 0x01;
  badSvc[0x1101] = 0x00;
  badSvc[0x1102] = 0x00;
  badSvc[0x1103] = 0xd4;
  const badSvcFile = join(dir, "bad-svc.elf");
  writeFileSync(badSvcFile, Uint8Array.from(badSvc));
  const rBadSvc = runCli(["verify-elf", "--elf", badSvcFile, "--project", dir]);
  assert.equal(rBadSvc.status, 1);
  assert.equal((JSON.parse(rBadSvc.stdout) as ElfVerifyResult).code, "elf-syscall");
});

/* ---- per-project allowed_syscalls allowlist ----------------------------- */

test("verify-elf accepts authored x86-64 syscalls whose constant numbers match project allowed_syscalls", () => {
  // Hand-authored x86-64 sequence (terminates via exit_group; no uncontrolled ret):
  //   31 c0              xor eax, eax          ; read (0)
  //   31 ff              xor edi, edi
  //   0f 05              syscall               ; offset +4
  //   b8 29 00 00 00     mov eax, 41           ; socket (41)
  //   bf 02 00 00 00     mov edi, 2
  //   0f 05              syscall               ; offset +16
  //   b8 e7 00 00 00     mov eax, 231          ; exit_group (231)
  //   31 ff              xor edi, edi
  //   0f 05              syscall               ; offset +25
  //   eb fe              jmp -2                ; offset +27 (total 29 bytes)
  const leafHex =
    "31c0" +
    "31ff" +
    "0f05" +
    "b829000000" +
    "bf02000000" +
    "0f05" +
    "b8e7000000" +
    "31ff" +
    "0f05" +
    "ebfe";
  const img = image({ codeHex: codeHex({ leafHex }) });
  const allowed = ["read", "socket", "exit_group"];
  const leafRanges: AuthoredRange[] = [
    {
      range_id: "leaf_main",
      file_offset: LEAF_RANGE_OFFSET,
      capacity: LEAF_CAPACITY,
      used_length: leafHex.length / 2,
      allowed_edges: [],
    },
  ];

  // Direct API check.
  const ok = verify(bytesOf(img), { ranges: leafRanges, allowedSyscalls: allowed });
  assert.equal(ok.ok, true, ok.message);
  assert.equal(ok.code, "verified");
  const authoredSites = ok.syscalls.filter((s) => s.span_kind === "authored");
  assert.equal(authoredSites.length, 3);
  assert.equal(authoredSites[0]?.allowed, true);
  assert.equal(authoredSites[0]?.syscall_number, 0);
  assert.equal(authoredSites[0]?.syscall_name, "read");
  assert.equal(authoredSites[1]?.allowed, true);
  assert.equal(authoredSites[1]?.syscall_number, 41);
  assert.equal(authoredSites[1]?.syscall_name, "socket");
  assert.equal(authoredSites[2]?.allowed, true);
  assert.equal(authoredSites[2]?.syscall_number, 231);
  assert.equal(authoredSites[2]?.syscall_name, "exit_group");
  const derived = deriveAllowedSyscalls(ok.syscalls);
  assert.ok(derived.includes("read"));
  assert.ok(derived.includes("exit_group"));
  // Syscalls outside SAFE_DERIVED_SYSCALLS (such as socket/openat/execve) must never widen derived seccomp.
  assert.equal(derived.includes("socket"), false);

  // CLI check through project.json allowed_syscalls.
  const dir = projectDir();
  writeFileSync(join(dir, "app"), img);
  const proj = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as {
    ranges: { used_length: number }[];
    allowed_syscalls?: string[];
  };
  (proj.ranges[0] as { used_length: number }).used_length = leafHex.length / 2;
  proj.allowed_syscalls = allowed;
  writeFileSync(join(dir, "project.json"), JSON.stringify(proj, null, 2));
  const cliOk = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
  assert.equal(cliOk.status, 0, cliOk.stdout + cliOk.stderr);
  const report = JSON.parse(cliOk.stdout) as ElfVerifyResult;
  assert.equal(report.ok, true);
  assert.equal(report.syscalls.filter((s) => s.span_kind === "authored" && s.allowed).length, 3);

  // Without allowed_syscalls in project.json, the exact same image is still refused.
  delete proj.allowed_syscalls;
  writeFileSync(join(dir, "project.json"), JSON.stringify(proj, null, 2));
  const cliDefault = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
  assert.equal(cliDefault.status, 1);
  assert.equal((JSON.parse(cliDefault.stdout) as ElfVerifyResult).code, "elf-syscall");
});

test("a direct branch into a catalog span must land on an instruction boundary", () => {
  // main at 0x1000: xor eax, eax (read); syscall; jmp into catalog+1, inside the catalog's first
  // instruction. Main accepted the branch because it only checked authored destinations.
  const jmpRel = 0x2001 - 0x1009;
  const relBytes = [jmpRel & 0xff, (jmpRel >> 8) & 0xff, (jmpRel >> 16) & 0xff, (jmpRel >> 24) & 0xff];
  const main = [...parseHex("31c00f05e9"), ...relBytes];
  const policy = syscallPolicy(
    [
      {
        span_id: "main",
        kind: "authored",
        file_offset: 0x1000,
        vaddr: 0x1000,
        bytes: main,
        audited: false,
        side_effect_class: null,
      },
      {
        span_id: "catalog/opaque@0.0.0",
        kind: "catalog",
        file_offset: 0x2000,
        vaddr: 0x2000,
        bytes: parseHex("4889c0"),
        audited: false,
        side_effect_class: null,
      },
    ],
    X86_64_ARCH,
    ["read"],
    0x1000,
  );
  assert.equal(policy.ok, false);
  if (!policy.ok) {
    assert.equal(policy.code, "elf-syscall");
    assert.match(policy.message, /targets interior offset \+1 of catalog/);
  }
});

test("an authored rt_sigreturn is refused", () => {
  const leafHex = "b80f000000" + "0f05" + "ebfe";
  const result = verify(bytesOf(image({ codeHex: codeHex({ leafHex }) })), {
    ranges: [
      {
        range_id: "leaf_main",
        file_offset: LEAF_RANGE_OFFSET,
        capacity: LEAF_CAPACITY,
        used_length: leafHex.length / 2,
        allowed_edges: [],
      },
    ],
    allowedSyscalls: ["rt_sigreturn"],
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-syscall");
  assert.match(result.message, /rt_sigreturn restores a signal context/);
});

test("verify-elf refuses a signal handler proved under a changed frame base", () => {
  // The handler store and the act pointer must name one address. Moving rbp between them makes
  // the proved SIG_IGN store land in a different frame slot than the act pointer names.
  const leafHex =
    "488d75f0" + "48c745f001000000" + "4883ed10" + "b80d000000" + "31ff" + "31d2" + "0f05" +
    "b8e7000000" + "31ff" + "0f05" + "ebfe";
  const result = verify(bytesOf(image({ codeHex: codeHex({ leafHex }) })), {
    ranges: [
      {
        range_id: "leaf_main",
        file_offset: LEAF_RANGE_OFFSET,
        capacity: LEAF_CAPACITY,
        used_length: leafHex.length / 2,
        allowed_edges: [],
      },
    ],
    allowedSyscalls: ["rt_sigaction", "exit_group"],
  });
  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-syscall");
  assert.match(result.message, /changes rbp/);

  // Reading the frame base is not changing it, so a compare or test does not block the proof.
  const cmpLeafHex =
    "488d75f0" + "48c745f001000000" + "4883fd10" + "4885ed" + "b80d000000" + "31ff" + "31d2" +
    "0f05" + "b8e7000000" + "31ff" + "0f05" + "ebfe";
  const compared = verify(bytesOf(image({ codeHex: codeHex({ leafHex: cmpLeafHex }) })), {
    ranges: [
      {
        range_id: "leaf_main",
        file_offset: LEAF_RANGE_OFFSET,
        capacity: LEAF_CAPACITY,
        used_length: cmpLeafHex.length / 2,
        allowed_edges: [],
      },
    ],
    allowedSyscalls: ["rt_sigaction", "exit_group"],
  });
  assert.equal(compared.ok, true, compared.message);
  assert.equal(compared.code, "verified");
});

test("code outside a trusted span may enter it only at its entry", () => {
  const hex = (text: string): number[] => parseHex(text);
  const authored = (bytes: number[], vaddr: number) => ({
    span_id: "main",
    kind: "authored" as const,
    file_offset: vaddr,
    vaddr,
    bytes,
    audited: false,
    side_effect_class: null,
  });
  const catalogExit = (vaddr: number) => ({
    span_id: "catalog/sys/x86_64/exit@0.0.0",
    kind: "catalog" as const,
    file_offset: vaddr,
    vaddr,
    bytes: hex("b8e7000000 0f05"),
    audited: true,
    side_effect_class: "syscall:exit",
  });
  const jumpTo = (from: number, bytes: number, target: number): number[] => {
    const rel = target - (from + bytes);
    return [rel & 0xff, (rel >> 8) & 0xff, (rel >> 16) & 0xff, (rel >> 24) & 0xff];
  };
  const refused = (spans: readonly never[], allowed?: string[]): { message: string } => {
    const result = syscallPolicy(spans as never, X86_64_ARCH, allowed, 0x1000);
    assert.equal(result.ok, false);
    return { message: result.ok ? "" : result.message };
  };

  // Z1: an authored range with no syscall byte jumps inside a catalog instruction. The target
  // checks used to run only when an authored syscall site asked for them.
  const intoInterior = authored([...hex("31c0 e9"), ...jumpTo(0x1000, 7, 0x2001)], 0x1000);
  const interiorMsg = refused([intoInterior, catalogExit(0x2000)] as never[], ["read"]);
  assert.match(interiorMsg.message, /targets interior offset \+1 of catalog/);
  const interiorNoAllow = refused([intoInterior, catalogExit(0x2000)] as never[]);
  assert.match(interiorNoAllow.message, /targets interior offset \+1 of catalog/);

  // Z2: the same interior jump lands on bytes inside an immediate that decode as `0f 05`.
  const opcodeInsideImm = {
    span_id: "catalog/worker@0.0.0",
    kind: "catalog" as const,
    file_offset: 0x2000,
    vaddr: 0x2000,
    bytes: hex("b80f050000 0f05"),
    audited: true,
    side_effect_class: "syscall:write",
  };
  const execveJump = authored([...hex("b83b000000 e9"), ...jumpTo(0x1000, 10, 0x2002)], 0x1000);
  const immMsg = refused([execveJump, opcodeInsideImm] as never[], ["read"]);
  assert.match(immMsg.message, /targets interior offset \+2 of catalog/);

  // Z3 and Z4: a jump to an audited syscall instruction at a real instruction boundary.
  const jumpToSite = authored([...hex("b801000000 e9"), ...jumpTo(0x1000, 10, 0x2005)], 0x1000);
  const siteMsg = refused([jumpToSite, catalogExit(0x2000)] as never[], ["read", "exit_group"]);
  assert.match(siteMsg.message, /enters catalog .* at \+5 instead of its entry/);

  const siteNoAllow = refused([jumpToSite, catalogExit(0x2000)] as never[]);
  assert.match(siteNoAllow.message, /enters catalog .* at \+5 instead of its entry/);

  const sigreturnJump = authored([...hex("b80f000000 e9"), ...jumpTo(0x1000, 10, 0x2005)], 0x1000);
  const sigreturnMsg = refused([sigreturnJump, catalogExit(0x2000)] as never[], ["read"]);
  assert.match(sigreturnMsg.message, /enters catalog .* at \+5 instead of its entry/);

  // A13 and E2: the envelope is trusted the same way, at an interior offset and at a syscall.
  const envelope = {
    span_id: "envelope",
    kind: "envelope" as const,
    file_offset: 0x3000,
    vaddr: 0x3000,
    bytes: [...hex("90".repeat(14)), ...hex("0f05"), ...hex("90".repeat(18)), ...hex("48b8"), 1, 2, 3, 4, 5, 6, 7, 8],
    audited: false,
    side_effect_class: null,
  };
  const intoEnvelope = authored([...hex("31c0 e9"), ...jumpTo(0x1000, 7, 0x3026)], 0x1000);
  const envelopeMsg = refused([intoEnvelope, envelope] as never[], ["read"]);
  assert.match(envelopeMsg.message, /targets interior offset \+38 of envelope/);

  const intoEnvelopeSyscall = authored([...hex("31c0 e9"), ...jumpTo(0x1000, 7, 0x300e)], 0x1000);
  const envelopeSiteMsg = refused([intoEnvelopeSyscall, envelope] as never[], ["read"]);
  assert.match(envelopeSiteMsg.message, /enters envelope .* at \+14 instead of its entry/);

  // Control: entering a catalog bundle at its first byte is still accepted.
  const caller = authored([...hex("e8"), ...jumpTo(0x1000, 5, 0x2000), ...hex("ebfe")], 0x1000);
  const ok = syscallPolicy([caller, catalogExit(0x2000)] as never, X86_64_ARCH, ["read"], 0x1000);
  assert.equal(ok.ok, true, ok.ok ? "" : ok.message);
});

/* ---- unresolved transfers into a trusted syscall site ------------------ */

/** A catalog range holding the shipped, audited `sys/read` primitive. */
function readCatalogRange(): CatalogRange {
  return {
    range_id: "catalog/read@0.0.0",
    file_offset: CATALOG_OFFSET,
    capacity: CATALOG_CAPACITY,
    used_length: parseHex(CATALOG_READ).length,
    verification_mode: "audited_syscall_primitive",
    side_effect_class: "syscall:read",
  };
}

/** `mov eax, 1` ; `mov ebx, <site>` ; jmp through the register. */
const JUMP_TO_SITE: string = "b801000000bb" + le32(CATALOG_READ_SITE);
const PUSH_RET_TO_SITE: string = JUMP_TO_SITE + "53c3";
const JMP_REG_TO_SITE: string = JUMP_TO_SITE + "ffe3";

test("an indirect jump into a catalog syscall site is refused without allowed_syscalls", () => {
  /* The leaf holds no syscall byte and the project declares no authored syscall, so the only
   * way a syscall runs is the jump: rbx names the audited primitive's `syscall`, which would
   * run with rax = 1 (write) and the leaf's arguments. The jump target is not static, so the
   * verifier refuses the transfer instead of the site. */
  const result = verifyElf(
    bytesOf(image({
      codeHex: standalonePayload([
        [LEAF_RANGE_OFFSET, JMP_REG_TO_SITE],
        [CATALOG_OFFSET, CATALOG_READ],
      ]),
      entry: CODE_VA + (LEAF_RANGE_OFFSET - CODE_OFFSET),
    })),
    {
      ranges: [{
        range_id: "leaf_main",
        file_offset: LEAF_RANGE_OFFSET,
        capacity: LEAF_CAPACITY,
        used_length: parseHex(JMP_REG_TO_SITE).length,
        allowed_edges: [],
      }],
      catalog: [readCatalogRange()],
      layout: "standalone",
    },
  );
  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-syscall");
  assert.match(
    result.message,
    new RegExp("indirect control flow at offset " + String(LEAF_RANGE_OFFSET + parseHex(JUMP_TO_SITE).length)),
  );
  assert.match(result.message, /could enter a catalog or envelope syscall site at an interior offset/);
});

test("push and ret into a catalog syscall site is refused without allowed_syscalls", () => {
  /* The push and ret never leave rax = 1 and never take a direct branch, so a policy that
   * watched only direct targets saw nothing. The return address is the primitive's `syscall`. */
  const result = verifyElf(
    bytesOf(image({
      codeHex: standalonePayload([
        [LEAF_RANGE_OFFSET, PUSH_RET_TO_SITE],
        [CATALOG_OFFSET, CATALOG_READ],
      ]),
      entry: CODE_VA + (LEAF_RANGE_OFFSET - CODE_OFFSET),
    })),
    {
      ranges: [{
        range_id: "leaf_main",
        file_offset: LEAF_RANGE_OFFSET,
        capacity: LEAF_CAPACITY,
        used_length: parseHex(PUSH_RET_TO_SITE).length,
        allowed_edges: [],
      }],
      catalog: [readCatalogRange()],
      layout: "standalone",
    },
  );
  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-syscall");
  assert.match(
    result.message,
    new RegExp("uncontrolled return at offset " + String(LEAF_RANGE_OFFSET + parseHex(JUMP_TO_SITE).length + 1)),
  );
  assert.match(result.message, /could enter a catalog or envelope syscall site at an interior offset/);
});

test("an indirect jump into a catalog syscall site is refused in the envelope layout", () => {
  /* The same transfer from the leaf the pinned envelope calls, next to the same audited
   * primitive: the layout the default `verify-elf` and `run-elf` use. */
  const result = verify(
    bytesOf(image({ codeHex: codeHex({ leafHex: JMP_REG_TO_SITE, catalogHex: CATALOG_READ }) })),
    {
      ranges: [{
        range_id: "leaf_main",
        file_offset: LEAF_RANGE_OFFSET,
        capacity: LEAF_CAPACITY,
        used_length: parseHex(JMP_REG_TO_SITE).length,
        allowed_edges: [],
      }],
      catalog: [readCatalogRange()],
    },
  );
  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-syscall");
  assert.match(result.message, /indirect control flow at offset \d+ in authored leaf_main could enter/);
});

test("push and ret into a catalog syscall site is refused in the envelope layout", () => {
  const result = verify(
    bytesOf(image({ codeHex: codeHex({ leafHex: PUSH_RET_TO_SITE, catalogHex: CATALOG_READ }) })),
    {
      ranges: [{
        range_id: "leaf_main",
        file_offset: LEAF_RANGE_OFFSET,
        capacity: LEAF_CAPACITY,
        used_length: parseHex(PUSH_RET_TO_SITE).length,
        allowed_edges: [],
      }],
      catalog: [readCatalogRange()],
    },
  );
  assert.equal(result.ok, false);
  assert.equal(result.code, "elf-syscall");
  assert.match(result.message, /uncontrolled return at offset \d+ in authored leaf_main could enter/);
});

/* A return whose slot is rewritten by an alias of the stack pointer is the same attack as
 * `push <site>; ret` with the push spelled differently. No register-by-register taint of the
 * stack pointer is sound (the alias can pass through any register, a 32-bit copy, an lea, or a
 * spill and reload, and a caller can pass the stack pointer as an argument), so a span that
 * returns may not write memory at all. Each shape is refused with and without an allowlist. */
for (const [shape, leafHex] of [
  ["a copy of a copy", "4889e2" + "4889d1" + "488931" + "c3"],
  ["a 32-bit copy", "89e2" + "89d1" + "8931" + "c3"],
  ["an lea then a copy", "488d1424" + "4889d1" + "488931" + "c3"],
  ["a spill then a reload", "488927" + "488b0f" + "488931" + "c3"],
] as readonly (readonly [string, string])[]) {
  test("a return reached through " + shape + " cannot enter a catalog syscall site", () => {
    for (const allowedSyscalls of [undefined, ["read"]]) {
      const result = verify(
        bytesOf(image({ codeHex: codeHex({ leafHex, catalogHex: CATALOG_READ }) })),
        {
          ranges: [{
            range_id: "leaf_main",
            file_offset: LEAF_RANGE_OFFSET,
            capacity: LEAF_CAPACITY,
            used_length: parseHex(leafHex).length,
            allowed_edges: [],
          }],
          catalog: [readCatalogRange()],
          allowedSyscalls,
        },
      );
      assert.equal(result.ok, false, shape + " must be refused");
      assert.equal(result.code, "elf-syscall", shape);
      assert.match(result.message, /uncontrolled return/, shape);
    }
  });
}

test("a leaf that returns through the envelope still verifies without allowed_syscalls", () => {
  /* The match for the four refusals above: the envelope calls the leaf, so its plain ret
   * reaches the call site, and no unchecked transfer exists. */
  const result = verify(bytesOf(image({ codeHex: codeHex({ leafHex: "31c0c3" }) })), {});

  assert.equal(result.ok, true, result.message);
  assert.equal(result.code, "verified");
});

test("calling a catalog primitive at its entry still verifies without allowed_syscalls", () => {
  /* A catalog primitive is called at its first byte, which is the only entry an audited
   * primitive sanctions. The caller itself must not return (its body would have to be pure),
   * so it loops after the call, as a program with an event loop does. */
  const leafHex = callHex(CODE_VA + (LEAF_RANGE_OFFSET - CODE_OFFSET), CODE_VA + (CATALOG_OFFSET - CODE_OFFSET))
    + "ebfe";
  const result = verify(
    bytesOf(image({ codeHex: codeHex({ leafHex, catalogHex: CATALOG_READ }) })),
    {
      ranges: [{
        range_id: "leaf_main",
        file_offset: LEAF_RANGE_OFFSET,
        capacity: LEAF_CAPACITY,
        used_length: parseHex(leafHex).length,
        allowed_edges: [],
      }],
      catalog: [readCatalogRange()],
    },
  );

  assert.equal(result.ok, true, result.message);
  assert.equal(result.code, "verified");
});

test("a digest-verified catalog placement keeps its bundle's own returns", () => {
  /* `img/aa_resolve` saves callee registers and restores them before it returns, which is
   * ordinary for a catalog routine and indistinguishable from a forged return target when the
   * bytes are the project's own. As the shipped bundle's bytes, matched by digest, it keeps the
   * bundle's stack discipline: the same image is accepted with the pin and refused without it. */
  const routine = Array.from(readHexFile(join(ROOT, "catalog/img/x86_64/aa_resolve@0.0.0/x86_64/code.hex")));
  assert.equal(routine.length <= 0x200, true, "the fixture fits the range below");
  const routineHex = routine.map((byte) => byte.toString(16).padStart(2, "0")).join("");
  const capacity = 0x200;
  const payload = (
    ENVELOPE_HEX +
    cc(LEAF_RANGE_OFFSET - CODE_OFFSET - parseHex(ENVELOPE_HEX).length) +
    routineHex +
    cc(capacity - routine.length) +
    cc(CODE_SIZE - (LEAF_RANGE_OFFSET - CODE_OFFSET) - capacity)
  );
  const placedRange: CatalogRange = {
    range_id: "catalog/aa_resolve@0.0.0",
    file_offset: LEAF_RANGE_OFFSET,
    capacity,
    used_length: routine.length,
    verification_mode: "self_verified",
    side_effect_class: "mem_write",
  };
  const imageBytes = bytesOf(image({ codeHex: payload }));

  const pinned = verifyElf(imageBytes, {
    ranges: [],
    catalog: [placedRange],
    pinnedCatalog: [placedRange.range_id],
  });
  assert.equal(pinned.ok, true, pinned.message);

  const unpinned = verifyElf(imageBytes, { ranges: [], catalog: [placedRange] });
  assert.equal(unpinned.ok, false);
  assert.equal(unpinned.code, "elf-syscall");
  assert.match(unpinned.message, /uncontrolled return/);
});

test("an indirect jump in an image with no trusted span still verifies", () => {
  /* With no envelope and no audited catalog span there is no syscall site a jump can enter,
   * so dispatch through a register stays allowed. */
  const landing = LEAF_RANGE_OFFSET + LEAF_CAPACITY;
  const leafHex = "bb" + le32(CODE_VA + (landing - CODE_OFFSET)) + "ffe3";
  const result = verifyElf(
    bytesOf(image({
      codeHex: standalonePayload([[LEAF_RANGE_OFFSET, leafHex], [landing, "ebfe"]]),
      entry: CODE_VA + (LEAF_RANGE_OFFSET - CODE_OFFSET),
    })),
    {
      ranges: [
        {
          range_id: "leaf_main",
          file_offset: LEAF_RANGE_OFFSET,
          capacity: LEAF_CAPACITY,
          used_length: parseHex(leafHex).length,
          allowed_edges: [],
        },
        { range_id: "landing", file_offset: landing, capacity: 0x10, used_length: 2, allowed_edges: [] },
      ],
      catalog: [],
      layout: "standalone",
    },
  );

  assert.equal(result.ok, true, result.message);
  assert.equal(result.code, "verified");
});

test("verify-elf refuses a signal handler that could enter an approved syscall site", () => {
  // rt_sigaction(0, &{sa_handler=leaf+30}, NULL, 8), then an approved exit_group at +30.
  // The handler address is the exit_group `syscall`, so a signal would run it with rax from
  // the interrupted context instead of the proved 231.
  const head = "488d75f0" + "48c745f0";
  const tail =
    "b80d000000" + "31ff" + "31d2" + "0f05" + "b8e7000000" + "31ff" + "0f05" + "ebfe";
  const leafHexAt = (handler: number): string => {
    let imm = "";
    for (let i = 0; i < 4; i++) {
      const byte = Math.floor(handler / 2 ** (8 * i)) % 256;
      imm += byte.toString(16).padStart(2, "0");
    }
    return head + imm + tail;
  };
  const verifyLeafHex = (leafHex: string): ElfVerifyResult =>
    verify(bytesOf(image({ codeHex: codeHex({ leafHex }) })), {
      ranges: [
        {
          range_id: "leaf_main",
          file_offset: LEAF_RANGE_OFFSET,
          capacity: LEAF_CAPACITY,
          used_length: leafHex.length / 2,
          allowed_edges: [],
        },
      ],
      allowedSyscalls: ["rt_sigaction", "exit_group"],
    });

  const codeHandler = verifyLeafHex(leafHexAt(LEAF_VA + 30));
  assert.equal(codeHandler.ok, false);
  assert.equal(codeHandler.code, "elf-syscall");
  assert.match(codeHandler.message, /signal handler/);

  // SIG_IGN enters no code, so the same leaf with sa_handler = 1 verifies.
  const ignored = verifyLeafHex(leafHexAt(1));
  assert.equal(ignored.ok, true, ignored.message);
  assert.equal(ignored.code, "verified");

  // Every other way to name the handler is refused rather than assumed safe.
  const tailOnly = tail;
  const variants: { name: string; leafHex: string; message: RegExp }[] = [
    {
      name: "act pointer from another register",
      leafHex: "4889c6" + tailOnly,
      message: /signal handler/,
    },
    {
      name: "act struct loaded from memory",
      leafHex: "488b75e8" + tailOnly,
      message: /signal handler/,
    },
    {
      name: "act pointer set before the call's basic block",
      leafHex:
        "48c745f001000000" + "31c0" + "0f05" + "488d75f0" + "b80d000000" + "31ff" + "31d2" +
        "0f05" + "b8e7000000" + "31ff" + "0f05" + "ebfe",
      message: /sa_handler/,
    },
    {
      name: "sa_handler written at another width",
      leafHex: "488d75f0" + "c745f001000000" + "b80d000000" + "31ff" + "31d2" + "0f05" +
        "b8e7000000" + "31ff" + "0f05" + "ebfe",
      message: /sa_handler/,
    },
    {
      name: "sa_handler slot rewritten through the stack pointer",
      leafHex:
        "488d75f0" + "48c745f001000000" + "50" + "48c7042402000000" + "58" + "b80d000000" +
        "31ff" + "31d2" + "0f05" + "b8e7000000" + "31ff" + "0f05" + "ebfe",
      message: /sa_handler/,
    },
    {
      name: "sa_handler slot rewritten through an indexed frame address",
      leafHex:
        "488d75f0" + "31c9" + "48c745f001000000" + "48c7440df000000000" + "b80d000000" +
        "31ff" + "31d2" + "0f05" + "b8e7000000" + "31ff" + "0f05" + "ebfe",
      message: /sa_handler/,
    },
  ];
  for (const variant of variants) {
    const refused = verifyLeafHex(variant.leafHex);
    assert.equal(refused.ok, false, `${variant.name} must be refused`);
    assert.equal(refused.code, "elf-syscall", variant.name);
    assert.match(refused.message, variant.message, variant.name);
  }

  // A no-op that rewrites the act register must not stand in for zeroing it. The published check
  // treated `mov rsi, rsi` as "act = 0", so a handler address went in with the proof skipped.
  const imm32 = (value: number): string => {
    let out = "";
    for (let i = 0; i < 4; i++) {
      out += (Math.floor(value / 2 ** (8 * i)) % 256).toString(16).padStart(2, "0");
    }
    return out;
  };
  const withExtra = (extra: string): string => head + imm32(LEAF_VA + 30) + extra + tail;
  const selfMoves: { name: string; extra: string }[] = [
    { name: "mov rsi, rsi", extra: "4889f6" },
    { name: "mov esi, esi", extra: "89f6" },
    { name: "add rsi, 0", extra: "4883c600" },
    { name: "mov rdi, rdi", extra: "4889ff" },
  ];
  for (const variant of selfMoves) {
    const refused = verifyLeafHex(withExtra(variant.extra));
    assert.equal(refused.ok, false, `${variant.name} must not prove act = 0`);
    assert.equal(refused.code, "elf-syscall", variant.name);
    assert.match(refused.message, /signal handler/, variant.name);
  }

  // The real zeroing forms still prove a null act argument, so the struct is never installed.
  const zeroed: { name: string; extra: string }[] = [
    { name: "xor rsi, rsi", extra: "4831f6" },
    { name: "mov esi, 0", extra: "be00000000" },
  ];
  for (const variant of zeroed) {
    const accepted = verifyLeafHex(withExtra(variant.extra));
    assert.equal(accepted.ok, true, `${variant.name} must prove a null act: ${accepted.message}`);
    assert.equal(accepted.code, "verified");
  }

  // A partial self-xor leaves the upper bits of the act register in place, so it proves nothing.
  const partialZero: { name: string; extra: string }[] = [
    { name: "xor sil, sil", extra: "4030f6" },
    { name: "xor si, si", extra: "6631f6" },
  ];
  for (const variant of partialZero) {
    const refused = verifyLeafHex(withExtra(variant.extra));
    assert.equal(refused.ok, false, `${variant.name} must not prove act = 0`);
    assert.equal(refused.code, "elf-syscall", variant.name);
    assert.match(refused.message, /signal handler/, variant.name);
  }

  // A store that lands inside the eight-byte sa_handler field also decides the handler, so a
  // partial or overlapping store after the full one is refused rather than skipped.
  const storeHead = "488d75f0";
  const fullIgn = "48c745f001000000";
  const overlapping = verifyLeafHex(storeHead + fullIgn + "c645f140" + tail);
  assert.equal(overlapping.ok, false, "an overlapping byte store must be refused");
  assert.equal(overlapping.code, "elf-syscall");
  assert.match(overlapping.message, /partial or overlapping store/);

  const dwordAtField = verifyLeafHex(storeHead + "c745f001000000" + tail);
  assert.equal(dwordAtField.ok, false, "a four-byte handler store must be refused");
  assert.equal(dwordAtField.code, "elf-syscall");
  assert.match(dwordAtField.message, /partial or overlapping store/);

  // A full-width store of 0 or 1 after an overlapping one still decides the whole field.
  const overwritten = verifyLeafHex(storeHead + "c645f140" + fullIgn + tail);
  assert.equal(overwritten.ok, true, overwritten.message);
  assert.equal(overwritten.code, "verified");

  // A read-modify-write after the store leaves the code address in the field while reading as
  // 0 or 1, so every such opcode is refused rather than taken for SIG_DFL or SIG_IGN.
  const codeStore = imm32(LEAF_VA + 30);
  const rmwOps: { name: string; op: string }[] = [
    { name: "or qword [slot], 1", op: "48834df001" },
    { name: "and qword [slot], 1", op: "488365f001" },
    { name: "xor qword [slot], 1", op: "488375f001" },
    { name: "add qword [slot], 1", op: "488345f001" },
    { name: "sub qword [slot], 1", op: "48836df001" },
    { name: "inc qword [slot]", op: "48ff45f0" },
    { name: "not qword [slot]", op: "48f755f0" },
    { name: "or byte [slot], 1", op: "804df001" },
  ];
  for (const variant of rmwOps) {
    const refused = verifyLeafHex(storeHead + "48c745f0" + codeStore + variant.op + tail);
    assert.equal(refused.ok, false, `${variant.name} must be refused`);
    assert.equal(refused.code, "elf-syscall", variant.name);
    assert.match(refused.message, /read-modify-write/, variant.name);
  }

  // A plain store of 0 or 1 after a read-modify-write still decides the field.
  const rmwThenStore = verifyLeafHex(storeHead + "48834df001" + fullIgn + tail);
  assert.equal(rmwThenStore.ok, true, rmwThenStore.message);
  assert.equal(rmwThenStore.code, "verified");
});

test("verify-elf allowed_syscalls fails closed on undeclared, dynamic, partial, branch-bypassed, clobbered, hidden, indirect, and sysenter cases", () => {
  const allowed = ["read", "write", "exit_group"];
  const verifyLeafHex = (leafHex: string): ElfVerifyResult =>
    verify(bytesOf(image({ codeHex: codeHex({ leafHex }) })), {
      ranges: [
        {
          range_id: "leaf_main",
          file_offset: LEAF_RANGE_OFFSET,
          capacity: LEAF_CAPACITY,
          used_length: leafHex.length / 2,
          allowed_edges: [],
        },
      ],
      allowedSyscalls: allowed,
    });

  // 1. Undeclared constant syscall (execve = 59 = 0x3b).
  const undeclared = verifyLeafHex("b83b0000000f05ebfe");
  assert.equal(undeclared.ok, false);
  assert.equal(undeclared.code, "elf-syscall");
  assert.match(undeclared.message, /execve/);

  // 2. Dynamic syscall number loaded from register (mov eax, edi; syscall; jmp -2).
  const dynamicReg = verifyLeafHex("89f80f05ebfe");
  assert.equal(dynamicReg.ok, false);
  assert.equal(dynamicReg.code, "elf-syscall");
  assert.match(dynamicReg.message, /unproved syscall number/);

  // 3. Arithmetic modification destroys constant proof (mov eax, 1; add eax, edi; syscall; jmp -2).
  const computed = verifyLeafHex("b80100000001f80f05ebfe");
  assert.equal(computed.ok, false);
  assert.equal(computed.code, "elf-syscall");
  assert.match(computed.message, /unproved syscall number/);

  // 4. Partial 8-bit / 16-bit write to al / ax leaves upper bits of rax unknown.
  const partialAl = verifyLeafHex("b0010f05ebfe");
  assert.equal(partialAl.ok, false);
  assert.equal(partialAl.code, "elf-syscall");
  assert.match(partialAl.message, /unproved syscall number/);

  const partialAx = verifyLeafHex("66b801000f05ebfe");
  assert.equal(partialAx.ok, false);
  assert.equal(partialAx.code, "elf-syscall");
  assert.match(partialAx.message, /unproved syscall number/);

  // 5. Branch target landing directly on syscall bypasses mov eax, 231 (eb 05 b8 e7 00 00 00 0f 05 eb fe).
  const branchBypass = verifyLeafHex("eb05b8e70000000f05ebfe");
  assert.equal(branchBypass.ok, false);
  assert.equal(branchBypass.code, "elf-syscall");
  assert.match(branchBypass.message, /unproved syscall number/);

  // 6. Call clobbers rax before syscall (b8 e7 00 00 00 e8 04 00 00 00 0f 05 eb fe eb fe).
  const callClobber = verifyLeafHex("b8e7000000e8040000000f05ebfeebfe");
  assert.equal(callClobber.ok, false);
  assert.equal(callClobber.code, "elf-syscall");
  assert.match(callClobber.message, /unproved syscall number/);

  // 7. Second syscall without reloading rax after first syscall clobbers rax.
  const doubleSyscall = verifyLeafHex("b8010000000f050f05ebfe");
  assert.equal(doubleSyscall.ok, false);
  assert.equal(doubleSyscall.code, "elf-syscall");
  assert.match(doubleSyscall.message, /unproved syscall number/);

  // 8. Hidden 0f 05 bytes inside an immediate operand (mov eax, 0x0000050f; jmp -2) remain refused.
  const hiddenImm = verifyLeafHex("b80f050000ebfe");
  assert.equal(hiddenImm.ok, false);
  assert.equal(hiddenImm.code, "elf-syscall");
  assert.match(hiddenImm.message, /do not start a decoded syscall instruction/);

  // 9. Indirect jump (jmp rax = ff e0) prevents proving constant syscall numbers.
  const indirectCf = verifyLeafHex("b8010000000f05ffe0");
  assert.equal(indirectCf.ok, false);
  assert.equal(indirectCf.code, "elf-syscall");
  assert.match(indirectCf.message, /indirect control flow/);

  // 10. sysenter bytes (0f 34) are always refused even inside a decodable immediate when allowed_syscalls is set.
  const sysenterRes = verifyLeafHex("b80f340000ebfe");
  assert.equal(sysenterRes.ok, false);
  assert.equal(sysenterRes.code, "elf-syscall");
  assert.match(sysenterRes.message, /sysenter/);

  // 11. Unknown syscall name passed directly to verifyElf fails closed.
  const unknownDirect = verify(bytesOf(image()), { allowedSyscalls: ["not_a_syscall"] });
  assert.equal(unknownDirect.ok, false);
  assert.equal(unknownDirect.code, "elf-syscall");

  // 12. Pinned envelope call target (0x401100) landing after a constant load inside an authored
  // range must invalidate the skipped load (cannot bypass constant setup via envelope entry).
  const envPrefixBypassHex = "b8e7000000" + "0f05" + "ebfe"; // +0: mov eax, 231; +5 (0x401100): syscall; jmp -2
  const gapBeforeBypass = LEAF_RANGE_OFFSET - 5 - (CODE_OFFSET + ENVELOPE_BYTES.length);
  const envBypassCode =
    ENVELOPE_HEX +
    cc(gapBeforeBypass) +
    envPrefixBypassHex +
    cc(LEAF_CAPACITY + 5 - envPrefixBypassHex.length / 2) +
    CATALOG_EXIT +
    cc(CATALOG_CAPACITY - CATALOG_USED) +
    cc(CODE_SIZE - (CATALOG_OFFSET - CODE_OFFSET) - CATALOG_CAPACITY);
  const envBypassRes = verify(bytesOf(image({ codeHex: envBypassCode })), {
    ranges: [
      {
        range_id: "leaf_main",
        file_offset: LEAF_RANGE_OFFSET - 5,
        capacity: LEAF_CAPACITY + 5,
        used_length: envPrefixBypassHex.length / 2,
        allowed_edges: [],
      },
    ],
    allowedSyscalls: allowed,
  });
  assert.equal(envBypassRes.ok, false);
  assert.equal(envBypassRes.code, "elf-syscall");
  assert.match(envBypassRes.message, /unproved syscall number/);

  // 13. Pinned envelope call target (0x401100) landing inside a multi-byte instruction in an
  // authored range must also fail closed.
  const envInteriorHex = "b8e7000000" + "0f05" + "ebfe";
  const gapBeforeInterior = LEAF_RANGE_OFFSET - 2 - (CODE_OFFSET + ENVELOPE_BYTES.length);
  const envInteriorCode =
    ENVELOPE_HEX +
    cc(gapBeforeInterior) +
    envInteriorHex +
    cc(LEAF_CAPACITY + 2 - envInteriorHex.length / 2) +
    CATALOG_EXIT +
    cc(CATALOG_CAPACITY - CATALOG_USED) +
    cc(CODE_SIZE - (CATALOG_OFFSET - CODE_OFFSET) - CATALOG_CAPACITY);
  const envInteriorRes = verify(bytesOf(image({ codeHex: envInteriorCode })), {
    ranges: [
      {
        range_id: "leaf_main",
        file_offset: LEAF_RANGE_OFFSET - 2,
        capacity: LEAF_CAPACITY + 2,
        used_length: envInteriorHex.length / 2,
        allowed_edges: [],
      },
    ],
    allowedSyscalls: allowed,
  });
  assert.equal(envInteriorRes.ok, false);
  assert.equal(envInteriorRes.code, "elf-syscall");
  assert.match(envInteriorRes.message, /interior offset/);

  // 14. ROP-style `push; ret` targeting an authored syscall after its constant setup must fail closed.
  //   48 8d 05 0c 00 00 00  lea rax, [rip+12]  ; points directly at `0f 05` below
  //   50                    push rax
  //   b8 3b 00 00 00        mov eax, 59        ; execve (not in allowed_syscalls)
  //   c3                    ret
  //   b8 e7 00 00 00        mov eax, 231       ; dead setup
  //   0f 05                 syscall
  //   eb fe                 jmp -2
  const ropPushRet = verifyLeafHex("488d050c00000050b83b000000c3b8e70000000f05ebfe");
  assert.equal(ropPushRet.ok, false);
  assert.equal(ropPushRet.code, "elf-syscall");
  assert.match(ropPushRet.message, /uncontrolled return/);

  // 15. Stack-slot overwrite `mov [rsp], rax; ret` onto an authored syscall must fail closed.
  const stackOverwriteRet = verifyLeafHex("488d050f00000048890424b83b000000c3b8e70000000f05ebfe");
  assert.equal(stackOverwriteRet.ok, false);
  assert.equal(stackOverwriteRet.code, "elf-syscall");
  assert.match(stackOverwriteRet.message, /uncontrolled return/);

  // 16. A `ret` in the same span as an authored `syscall` (e.g. `read` overwriting `[rsp]`) must fail closed.
  const syscallThenRet = verifyLeafHex("31c00f05c3");
  assert.equal(syscallThenRet.ok, false);
  assert.equal(syscallThenRet.code, "elf-syscall");
  assert.match(syscallThenRet.message, /uncontrolled return/);

  // 17. Jumping (`jmp`) into a separate pure `ret` gadget after pushing a forged target must fail closed.
  const mainJmpToRet = "488d050c00000050b83b000000e909000000b8e70000000f05ebfe"; // 27 B (0x1000..0x101a)
  const pureRetGadget = "c3"; // 1 B at 0x101b
  const jmpRetRes = syscallPolicy(
    [
      {
        span_id: "main",
        kind: "authored",
        file_offset: 0x1000,
        vaddr: 0x1000,
        bytes: parseHex(mainJmpToRet),
        audited: false,
        side_effect_class: null,
      },
      {
        span_id: "ret_gadget",
        kind: "authored",
        file_offset: 0x101b,
        vaddr: 0x101b,
        bytes: parseHex(pureRetGadget),
        audited: false,
        side_effect_class: null,
      },
    ],
    X86_64_ARCH,
    allowed,
    0x1000,
  );
  assert.equal(jmpRetRes.ok, false);
  if (!jmpRetRes.ok) {
    assert.equal(jmpRetRes.code, "elf-syscall");
    assert.match(jmpRetRes.message, /uncontrolled return/);
  }

  // 18. Falling through from a preceding span into a pure `ret` span must fail closed even if also called.
  const fallthroughCaller = "e808000000b8e70000000f05"; // 12 B (ends with syscall, falls through to 0x100c!)
  const fallthroughRetRes = syscallPolicy(
    [
      {
        span_id: "main",
        kind: "authored",
        file_offset: 0x1000,
        vaddr: 0x1000,
        bytes: parseHex(fallthroughCaller),
        audited: false,
        side_effect_class: null,
      },
      {
        span_id: "pure_leaf",
        kind: "authored",
        file_offset: 0x100c,
        vaddr: 0x100c,
        bytes: [0xc3],
        audited: false,
        side_effect_class: null,
      },
    ],
    X86_64_ARCH,
    allowed,
    0x1000,
  );
  assert.equal(fallthroughRetRes.ok, false);
  if (!fallthroughRetRes.ok) {
    assert.equal(fallthroughRetRes.code, "elf-syscall");
    assert.match(fallthroughRetRes.message, /uncontrolled return/);
  }

  // 19. Positive control: a call-only pure leaf containing `ret` preceded by an unconditional jmp verifies cleanly.
  const safeCaller = "e809000000b8e70000000f05ebfe"; // 14 B (0x1000..0x100d): call 0x100e; mov eax,231; syscall; jmp -2
  const safePureLeaf = "31c0c3"; // 3 B (0x100e..0x1010): xor eax,eax; ret
  const safeRetRes = syscallPolicy(
    [
      {
        span_id: "main",
        kind: "authored",
        file_offset: 0x1000,
        vaddr: 0x1000,
        bytes: parseHex(safeCaller),
        audited: false,
        side_effect_class: null,
      },
      {
        span_id: "pure_leaf",
        kind: "authored",
        file_offset: 0x100e,
        vaddr: 0x100e,
        bytes: parseHex(safePureLeaf),
        audited: false,
        side_effect_class: null,
      },
    ],
    X86_64_ARCH,
    allowed,
    0x1000,
  );
  assert.equal(safeRetRes.ok, true);
});

test("project.json allowed_syscalls validation fails closed on malformed or target-mismatched lists", () => {
  const dir = projectDir();
  writeFileSync(join(dir, "app"), image());
  const baseProj = JSON.parse(readFileSync(join(dir, "project.json"), "utf8")) as Record<string, unknown>;

  const badCases: { label: string; value: unknown }[] = [
    { label: "non-array", value: "read" },
    { label: "non-string item", value: [0] },
    { label: "unknown syscall", value: ["read", "totally_fake_syscall"] },
    { label: "duplicate syscall", value: ["read", "read"] },
  ];
  for (const bad of badCases) {
    const next = { ...baseProj, allowed_syscalls: bad.value };
    writeFileSync(join(dir, "project.json"), JSON.stringify(next, null, 2));
    const res = runCli(["verify-elf", "--elf", join(dir, "app"), "--project", dir]);
    assert.equal(res.status, 1, bad.label);
    const parsed = JSON.parse(res.stdout) as { ok: boolean; code: string };
    assert.equal(parsed.ok, false, bad.label);
    assert.equal(parsed.code, "project-invalid", bad.label);
  }
});

test("syscallPolicy supports constant-number AArch64 allowed_syscalls and fails closed on unproved or undeclared svc #0", () => {
  // AArch64 little-endian words:
  //   movz x8, #64  (write)      = 0xd2800808 -> 08 08 80 d2
  //   svc #0                     = 0xd4000001 -> 01 00 00 d4
  //   movz x8, #94  (exit_group) = 0xd2800bc8 -> c8 0b 80 d2
  //   svc #0                     = 0xd4000001 -> 01 00 00 d4
  //   b .                        = 0x14000000 -> 00 00 00 14
  const okSpan: SyscallSpan = {
    span_id: "main",
    kind: "authored",
    file_offset: 0x1000,
    vaddr: 0x1000,
    bytes: [
      0x08, 0x08, 0x80, 0xd2,
      0x01, 0x00, 0x00, 0xd4,
      0xc8, 0x0b, 0x80, 0xd2,
      0x01, 0x00, 0x00, 0xd4,
      0x00, 0x00, 0x00, 0x14,
    ],
    audited: false,
    side_effect_class: null,
  };
  const ok = syscallPolicy([okSpan], AARCH64_ARCH, ["write", "exit_group"], 0x1000);
  assert.equal(ok.ok, true);
  assert.equal(ok.sites.length, 2);
  assert.equal(ok.sites[0]?.syscall_number, 64);
  assert.equal(ok.sites[0]?.syscall_name, "write");
  assert.equal(ok.sites[1]?.syscall_number, 94);
  assert.equal(ok.sites[1]?.syscall_name, "exit_group");

  // Negative 1: undeclared AArch64 syscall (execve = 221: movz x8, #221 = 0xd2801ba8).
  const undeclaredSpan: SyscallSpan = {
    ...okSpan,
    bytes: [
      0xa8, 0x1b, 0x80, 0xd2,
      0x01, 0x00, 0x00, 0xd4,
      0x00, 0x00, 0x00, 0x14,
    ],
  };
  const badUndeclared = syscallPolicy([undeclaredSpan], AARCH64_ARCH, ["write", "exit_group"], 0x1000);
  assert.equal(badUndeclared.ok, false);
  if (!badUndeclared.ok) {
    assert.equal(badUndeclared.code, "elf-syscall");
    assert.match(badUndeclared.message, /execve/);
  }

  // Negative 2: unproved x8 (mov x8, x0 = 0xaa0003e8; svc #0; b .).
  const unprovedSpan: SyscallSpan = {
    ...okSpan,
    bytes: [
      0xe8, 0x03, 0x00, 0xaa,
      0x01, 0x00, 0x00, 0xd4,
      0x00, 0x00, 0x00, 0x14,
    ],
  };
  const badUnproved = syscallPolicy([unprovedSpan], AARCH64_ARCH, ["write", "exit_group"], 0x1000);
  assert.equal(badUnproved.ok, false);
  if (!badUnproved.ok) {
    assert.equal(badUnproved.code, "elf-syscall");
    assert.match(badUnproved.message, /unproved syscall number/);
  }

  // Negative 3: AArch64 `ret x0` (0xd65f0000) is an indirect register branch and must fail closed.
  const retX0Span: SyscallSpan = {
    ...okSpan,
    bytes: [
      0x08, 0x08, 0x80, 0xd2, // movz x8, #64 (write)
      0x01, 0x00, 0x00, 0xd4, // svc #0
      0x00, 0x00, 0x5f, 0xd6, // ret x0
    ],
  };
  const badRetX0 = syscallPolicy([retX0Span], AARCH64_ARCH, ["write"], 0x1000);
  assert.equal(badRetX0.ok, false);
  if (!badRetX0.ok) {
    assert.equal(badRetX0.code, "elf-syscall");
    assert.match(badRetX0.message, /indirect control flow/);
  }

  // Negative 4: AArch64 `orr x8, xzr, #0xff` (logical bitmask immediate = 255) must not be misproved as 0.
  const orrImmSpan: SyscallSpan = {
    ...okSpan,
    bytes: [
      0xe8, 0x1f, 0x40, 0xb2, // orr x8, xzr, #0xff (mov x8, #0xff = 255)
      0x01, 0x00, 0x00, 0xd4, // svc #0
      0x00, 0x00, 0x00, 0x14, // b .
    ],
  };
  const badOrrImm = syscallPolicy([orrImmSpan], AARCH64_ARCH, ["write"], 0x1000);
  assert.equal(badOrrImm.ok, false);
  if (!badOrrImm.ok) {
    assert.equal(badOrrImm.code, "elf-syscall");
  }

  // Negative 5: AArch64 pinned envelope `bl 0x1100` landing after `movz x8, #94` at 0x10fc must fail closed.
  const armEnvSpan: SyscallSpan = {
    span_id: "envelope",
    kind: "envelope",
    file_offset: 0x1000,
    vaddr: 0x1000,
    bytes: ARM64_PIE_ENVELOPE_BYTES,
    audited: true,
    side_effect_class: null,
  };
  const armEnvBypassAuthored: SyscallSpan = {
    span_id: "leaf_main",
    kind: "authored",
    file_offset: 0x10fc,
    vaddr: 0x10fc,
    bytes: [
      0xc8, 0x0b, 0x80, 0xd2, // 0x10fc: movz x8, #94 (exit_group) — skipped by envelope bl 0x1100
      0x01, 0x00, 0x00, 0xd4, // 0x1100: svc #0
      0x00, 0x00, 0x00, 0x14, // 0x1104: b .
    ],
    audited: false,
    side_effect_class: null,
  };
  const badArmEnvBypass = syscallPolicy([armEnvSpan, armEnvBypassAuthored], AARCH64_ARCH, ["exit_group"], 0x1000);
  assert.equal(badArmEnvBypass.ok, false);
  if (!badArmEnvBypass.ok) {
    assert.equal(badArmEnvBypass.code, "elf-syscall");
    assert.match(badArmEnvBypass.message, /unproved syscall number/);
  }

  // Negative 6: AArch64 `adr x30, +16; movz x8, #221; ret` onto `svc #0` must fail closed.
  const armAdrRetSpan: SyscallSpan = {
    ...okSpan,
    bytes: [
      0x9e, 0x00, 0x00, 0x10, // +0:  adr x30, +16 (0x1010 -> svc #0)
      0xa8, 0x1b, 0x80, 0xd2, // +4:  movz x8, #221 (execve)
      0xc0, 0x03, 0x5f, 0xd6, // +8:  ret
      0xc8, 0x0b, 0x80, 0xd2, // +12: movz x8, #94 (dead setup)
      0x01, 0x00, 0x00, 0xd4, // +16: svc #0
      0x00, 0x00, 0x00, 0x14, // +20: b .
    ],
  };
  const badArmAdrRet = syscallPolicy([armAdrRetSpan], AARCH64_ARCH, ["exit_group"], 0x1000);
  assert.equal(badArmAdrRet.ok, false);
  if (!badArmAdrRet.ok) {
    assert.equal(badArmAdrRet.code, "elf-syscall");
    assert.match(badArmAdrRet.message, /uncontrolled return/);
  }

  // Negative 7: AArch64 `b` (non-`bl`) into a separate pure `ret` span must fail closed.
  const armBranchToRet = syscallPolicy(
    [
      {
        span_id: "main",
        kind: "authored",
        file_offset: 0x1000,
        vaddr: 0x1000,
        bytes: [
          0x03, 0x00, 0x00, 0x14, // +0:  b +12 (0x100c -> ret_gadget)
          0xc8, 0x0b, 0x80, 0xd2, // +4:  movz x8, #94
          0x01, 0x00, 0x00, 0xd4, // +8:  svc #0
        ],
        audited: false,
        side_effect_class: null,
      },
      {
        span_id: "ret_gadget",
        kind: "authored",
        file_offset: 0x100c,
        vaddr: 0x100c,
        bytes: [0xc0, 0x03, 0x5f, 0xd6], // ret
        audited: false,
        side_effect_class: null,
      },
    ],
    AARCH64_ARCH,
    ["exit_group"],
    0x1000,
  );
  assert.equal(armBranchToRet.ok, false);
  if (!armBranchToRet.ok) {
    assert.equal(armBranchToRet.code, "elf-syscall");
    assert.match(armBranchToRet.message, /uncontrolled return/);
  }
});
