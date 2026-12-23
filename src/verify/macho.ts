/** Read-only layout checks for thin, dynamically linked macOS Arm64 executables.
 * Field offsets and command numbers follow Apple's <mach-o/loader.h>.
 * A layout verdict says nothing about the instructions or signature authenticity.
 */
import { createHash } from "node:crypto";
import { AARCH64_ARCH, trapByteAt } from "../arch/descriptor.ts";
import type { RangeSpec } from "../project/project.ts";
import { MACHO_PIE } from "../templates/templates.ts";

/** Pin every byte outside leaf_main, including load commands and __LINKEDIT. */
export const MACHO_PIN = "sha256:6e9a95bbc2c85e0c7bb8a8506d8ab9eaa44ea797b53225b73a82e36102577714";

export function matchesMachOEnvelope(app: readonly number[]): boolean {
  if (app.length !== MACHO_PIE.image_size) return false;
  const hash = createHash("sha256");
  hash.update(Buffer.from(app.slice(0, MACHO_PIE.file_offset)));
  hash.update(Buffer.from(app.slice(MACHO_PIE.file_offset + MACHO_PIE.capacity)));
  return "sha256:" + hash.digest("hex") === MACHO_PIN;
}

export function validMachOSlot(app: readonly number[], ranges: readonly RangeSpec[]): boolean {
  const slot = ranges[0];
  if (ranges.length !== 1 || !slot || slot.range_id !== MACHO_PIE.range_id || slot.catalog !== undefined ||
      slot.file_offset !== MACHO_PIE.file_offset || slot.capacity !== MACHO_PIE.capacity ||
      slot.allowed_edges.length !== 0 || !slot.used_length || slot.used_length % 4 !== 0) return false;
  for (let i = slot.used_length; i < slot.capacity; i++) {
    if (app[slot.file_offset + i] !== trapByteAt(AARCH64_ARCH, i - slot.used_length)) return false;
  }
  return true;
}

export const MAX_MACHO_BYTES = 64 * 1024 * 1024;
const PAGE = 0x4000;
const REQUIRED_FLAGS = 0x200004; // MH_PIE | MH_DYLDLINK
const ALLOWED_FLAGS = REQUIRED_FLAGS | 0x81 | 0x18000 | 0x800000 | 0x1000000; // two-level, weak symbols, TLS, NX heap
const LC_SEGMENT_64 = 0x19;
const LC_MAIN = 0x80000028;
const LC_CODE_SIGNATURE = 0x1d;
const LC_SYMTAB = 0x02;
const LC_DYSYMTAB = 0x0b;
const LC_LOAD_DYLIB = 0x0c;
const LC_LOAD_DYLINKER = 0x0e;
const LC_BUILD_VERSION = 0x32;
const LC_UUID = 0x1b;
const LC_SOURCE_VERSION = 0x2a;
const LC_FUNCTION_STARTS = 0x26;
const LC_DATA_IN_CODE = 0x29;
const LC_DYLD_EXPORTS_TRIE = 0x80000033;
const LC_DYLD_CHAINED_FIXUPS = 0x80000034;

type Span = { offset: number; size: number };
type Segment = { name: string; file_offset: number; file_size: number; vm_address: number; vm_size: number; permissions: string };
type Refusal = { ok: false; code: "macho-layout"; message: string; offset: number | null };
export type MachOLayout = Refusal | {
  ok: true;
  code: "macho-layout-verified";
  scope: "layout-only";
  target: "darwin-aarch64";
  bytes: number;
  sha256: string;
  entry_offset: number;
  text: Span;
  segments: Segment[];
  code_signature: Span | null;
};

function refuse(offset: number | null, message: string): Refusal {
  return { ok: false, code: "macho-layout", message, offset };
}

// The enclosing header, command or section is bounded before any field is read.
function u32(b: Uint8Array, at: number): number {
  return (b[at]! | (b[at + 1]! << 8) | (b[at + 2]! << 16) | (b[at + 3]! << 24)) >>> 0;
}

function u64(b: Uint8Array, at: number): number {
  return u32(b, at) + u32(b, at + 4) * 4294967296;
}

function paddedName(b: Uint8Array, at: number, size: number): string {
  let name = "";
  for (let i = 0; i < size; i++) {
    const c = b[at + i]!;
    if (c === 0) continue;
    if (name.length !== i || c < 32 || c > 126) return "";
    name += String.fromCharCode(c);
  }
  return name;
}

export function verifyMachOLayout(b: Uint8Array): MachOLayout {
  if (b.length < 32 || b.length > MAX_MACHO_BYTES) return refuse(null, "Mach-O image size outside bounds");
  if (u32(b, 0) !== 0xfeedfacf) return refuse(0, "expected a thin little-endian Mach-O 64 header");
  if (u32(b, 4) !== 0x0100000c || u32(b, 8) !== 0) return refuse(4, "expected ARM64 with subtype ALL");
  if (u32(b, 12) !== 2) return refuse(12, "expected MH_EXECUTE");
  const flags = u32(b, 24);
  if ((flags & REQUIRED_FLAGS) !== REQUIRED_FLAGS || (flags & ~ALLOWED_FLAGS) !== 0 || u32(b, 28) !== 0) {
    return refuse(24, "expected a dynamic PIE with supported flags and a non-executable stack");
  }
  const count = u32(b, 16);
  const headerEnd = 32 + u32(b, 20);
  if (headerEnd > PAGE || headerEnd > b.length || headerEnd % 8 !== 0 || count > (headerEnd - 32) / 8) {
    return refuse(16, "load command table exceeds the image or is misaligned");
  }

  const segments: Segment[] = [];
  const names = ["__PAGEZERO", "__TEXT", "__DATA_CONST", "__DATA", "__LINKEDIT"];
  const seen = new Set<number>();
  const tables: Span[] = [];
  let text: Span | null = null;
  let signature: Span | null = null;
  let entry = -1;
  let fileEnd = 0;
  let vmEnd = 0;
  let lastSegment = -1;
  let linkStart = -1;
  let symbols = -1;
  let dynamicSymbols = -1;
  let pos = 32;

  for (let i = 0; i < count; i++) {
    if (pos + 8 > headerEnd) return refuse(pos, "truncated load command");
    const cmd = u32(b, pos);
    const size = u32(b, pos + 4);
    if (size < 8 || size % 8 !== 0 || pos + size > headerEnd) return refuse(pos + 4, "invalid load command size");
    if (cmd !== LC_SEGMENT_64 && seen.has(cmd)) return refuse(pos, "duplicate load command");
    seen.add(cmd);
    if (cmd === LC_SEGMENT_64) {
      if (size < 72 || size !== 72 + 80 * u32(b, pos + 64)) return refuse(pos, "invalid segment section count");
      const name = paddedName(b, pos + 8, 16);
      const index = names.indexOf(name);
      if (index <= lastSegment || (lastSegment < 1 && index !== lastSegment + 1)) {
        return refuse(pos + 8, "unsupported, missing or out-of-order segment");
      }
      lastSegment = index;
      const vm = u64(b, pos + 24);
      const vmSize = u64(b, pos + 32);
      const file = u64(b, pos + 40);
      const fileSize = u64(b, pos + 48);
      if (vm !== vmEnd || vmSize === 0 || vmSize % PAGE !== 0 || !Number.isSafeInteger(vm + vmSize) ||
          file !== fileEnd || file % PAGE !== 0 || fileSize > vmSize || fileSize > b.length - file) {
        return refuse(pos + 24, "invalid or noncontiguous segment mapping");
      }
      vmEnd = vm + vmSize;
      fileEnd = file + fileSize;
      const protection = name === "__PAGEZERO" ? 0 : name === "__TEXT" ? 5 : name === "__LINKEDIT" ? 1 : 3;
      if (u32(b, pos + 56) !== protection || u32(b, pos + 60) !== protection ||
          u32(b, pos + 68) !== (name === "__DATA_CONST" ? 0x10 : 0)) {
        return refuse(pos + 56, "invalid segment protections or flags for " + name);
      }
      if (name === "__PAGEZERO" && (vmSize !== 0x100000000 || fileSize !== 0 || size !== 72)) {
        return refuse(pos, "invalid __PAGEZERO guard");
      }
      if (name === "__TEXT" && (fileSize !== vmSize || fileSize < headerEnd)) return refuse(pos, "invalid __TEXT mapping");
      if (name === "__LINKEDIT") {
        if (size !== 72 || fileSize === 0 || vmSize !== Math.ceil(fileSize / PAGE) * PAGE) {
          return refuse(pos, "invalid __LINKEDIT mapping");
        }
        linkStart = file;
      }
      segments.push({
        name, file_offset: file, file_size: fileSize, vm_address: vm, vm_size: vmSize,
        permissions: protection === 5 ? "r-x" : protection === 3 ? "rw-" : protection === 1 ? "r--" : "---",
      });

      let sectionEnd = vm;
      for (let s = pos + 72; s < pos + size; s += 80) {
        const section = paddedName(b, s, 16);
        const addr = u64(b, s + 32);
        const length = u64(b, s + 40);
        const offset = u32(b, s + 48);
        const align = u32(b, s + 52);
        const attributes = u32(b, s + 64);
        const kind = attributes & 0xff;
        const zeroFill = kind === 1 || kind === 0xc || kind === 0x12;
        if (section === "" || paddedName(b, s + 16, 16) !== name || addr < sectionEnd ||
            addr > vmEnd || length > vmEnd - addr || align > 31 || addr % (2 ** align) !== 0 ||
            u32(b, s + 56) !== 0 || u32(b, s + 60) !== 0 || kind > 0x16) {
          return refuse(s, "invalid, overlapping or relocatable section");
        }
        sectionEnd = addr + length;
        const mapped = file + (addr - vm);
        if (zeroFill) {
          if (offset !== 0 || name === "__TEXT" || mapped + PAGE <= fileEnd) return refuse(s + 48, "invalid zero-fill section");
          // A zero-fill section can start in the padding of the last file-backed page.
          const limit = Math.min(fileEnd, mapped + length);
          for (let k = mapped; k < limit; k++) {
            if (b[k] !== 0) return refuse(k, "nonzero file byte in a zero-fill section");
          }
        } else if (offset < headerEnd || offset !== mapped || offset + length > fileEnd) {
          return refuse(s + 48, "section file range does not match its virtual mapping");
        }
        if (section === "__text") {
          if (name !== "__TEXT" || text !== null || attributes !== 0x80000400 ||
              align < 2 || length < 4 || length % 4 !== 0) return refuse(s, "invalid __TEXT,__text section");
          text = { offset, size: length };
        }
      }
    } else if (cmd === LC_MAIN) {
      if (size !== 24 || u64(b, pos + 16) !== 0) return refuse(pos, "invalid LC_MAIN or custom stack");
      entry = u64(b, pos + 8);
    } else if (cmd === LC_LOAD_DYLINKER || cmd === LC_LOAD_DYLIB) {
      const start = cmd === LC_LOAD_DYLINKER ? 12 : 24;
      const path = cmd === LC_LOAD_DYLINKER ? "/usr/lib/dyld" : "/usr/lib/libSystem.B.dylib";
      if (size !== Math.ceil((start + path.length + 1) / 8) * 8 || u32(b, pos + 8) !== start ||
          paddedName(b, pos + start, size - start) !== path) return refuse(pos, "unsupported loader or library");
    } else if (cmd === LC_BUILD_VERSION) {
      if (size < 24 || size !== 24 + 8 * u32(b, pos + 20) || u32(b, pos + 8) !== 1 ||
          u32(b, pos + 12) < 0x000b0000 || u32(b, pos + 16) < u32(b, pos + 12)) {
        return refuse(pos, "invalid macOS build version");
      }
    } else if (cmd === LC_UUID || cmd === LC_SOURCE_VERSION) {
      if (size !== (cmd === LC_UUID ? 24 : 16)) return refuse(pos, "invalid identifier command size");
    } else if (cmd === LC_SYMTAB) {
      if (size !== 24 || u32(b, pos + 20) === 0) return refuse(pos, "invalid LC_SYMTAB or empty string table");
      symbols = u32(b, pos + 12);
      tables.push({ offset: u32(b, pos + 8), size: symbols * 16 });
      tables.push({ offset: u32(b, pos + 16), size: u32(b, pos + 20) });
    } else if (cmd === LC_DYSYMTAB) {
      if (size !== 80) return refuse(pos, "invalid LC_DYSYMTAB size");
      dynamicSymbols = 0;
      for (let j = 8; j < 32; j += 8) {
        if (u32(b, pos + j) !== dynamicSymbols) return refuse(pos + j, "noncontiguous symbol groups");
        dynamicSymbols += u32(b, pos + j + 4);
      }
      for (let j = 32; j < 80; j += 4) {
        if (j !== 56 && j !== 60 && u32(b, pos + j) !== 0) return refuse(pos + j, "unsupported dynamic symbol table");
      }
      tables.push({ offset: u32(b, pos + 56), size: u32(b, pos + 60) * 4 });
    } else if (cmd === LC_CODE_SIGNATURE || cmd === LC_FUNCTION_STARTS || cmd === LC_DATA_IN_CODE ||
               cmd === LC_DYLD_EXPORTS_TRIE || cmd === LC_DYLD_CHAINED_FIXUPS) {
      if (size !== 16) return refuse(pos, "invalid link-edit command size");
      const span = { offset: u32(b, pos + 8), size: u32(b, pos + 12) };
      if (cmd === LC_DATA_IN_CODE && span.size !== 0) return refuse(pos, "embedded data in code is unsupported");
      if (cmd !== LC_DATA_IN_CODE && span.size === 0) return refuse(pos, "empty link-edit range");
      if (cmd === LC_CODE_SIGNATURE) {
        if (span.offset % 16 !== 0 || span.offset + span.size !== b.length) {
          return refuse(pos, "invalid code signature range");
        }
        signature = span;
      }
      tables.push(span);
    } else {
      return refuse(pos, "unsupported load command");
    }
    pos += size;
  }
  if (pos !== headerEnd) return refuse(pos, "load commands do not fill sizeofcmds");
  if (linkStart < 0 || fileEnd !== b.length || !seen.has(LC_LOAD_DYLINKER) ||
      !seen.has(LC_LOAD_DYLIB) || !seen.has(LC_BUILD_VERSION) || !seen.has(LC_SYMTAB)) {
    return refuse(16, "incomplete segment map or missing required load command");
  }
  if (text === null || entry % 4 !== 0 || entry < text.offset || entry + 4 > text.offset + text.size) {
    return refuse(null, "LC_MAIN must point to an aligned instruction in __TEXT,__text");
  }
  if (dynamicSymbols >= 0 && dynamicSymbols !== symbols) return refuse(null, "inconsistent symbol counts");
  tables.sort((a, b) => a.offset - b.offset);
  let end = linkStart;
  for (const table of tables) {
    if (table.size === 0 && table.offset === 0) continue;
    if (table.offset < linkStart || table.offset + table.size > fileEnd || (table.size > 0 && table.offset < end)) {
      return refuse(null, "overlapping or out-of-bounds __LINKEDIT range");
    }
    if (table.size > 0) end = table.offset + table.size;
  }
  return {
    ok: true, code: "macho-layout-verified", scope: "layout-only", target: "darwin-aarch64",
    bytes: b.length, sha256: "sha256:" + createHash("sha256").update(b).digest("hex"),
    entry_offset: entry, text, segments, code_signature: signature,
  };
}
