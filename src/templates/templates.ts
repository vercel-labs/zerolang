/**
 * Starting images a project begins from.
 *
 * A template is the same artifacts the contract defines: a container, a range placed
 * inside it at the profile's fixed offset and capacity, the intent written, and a public
 * suite that passes as shipped. Every byte of a template is authored here, including the
 * ELF64 header and program headers; nothing in this module assembles, synthesizes, or
 * rewrites an instruction or a header field. `zero create --template` copies the bytes
 * verbatim into the new project and publishes the first revision.
 *
 * The `elf64-pie` layout, all of it page-aligned so a loader maps each segment at the
 * address its program header names:
 *
 *   0x0000  ELF header and two program headers   (R,  vaddr 0x400000, 0x200 bytes)
 *   0x1000  the leaf range, `leaf_main`          (RX, vaddr 0x401000, 128 bytes)
 *
 * The entry point is the first byte of the leaf range, so a loader enters the leaf
 * directly. A leaf returns to its caller, and this image has no caller yet: the envelope
 * that reads stdin, calls the range, prints the result, and exits is pinned by the
 * profile in a later step. `zero run-elf` refuses the image as `elf-dynamic-base` today,
 * because the guest helper maps only an image that names its own load address and this
 * one asks to be placed by its loader.
 *
 * The bytes below are the whole first page, so the only `0xCC` in the image is the trap
 * padding inside the range. The gap between the two segments is never mapped or entered.
 */
import { DEFAULT_ARCH, X86_64_ARCH, type ArchDescriptor, type ArchId } from "../arch/descriptor.ts";
import { parseHexInput } from "../verify/parse-hex.ts";

export type Template = {
  /** The name `--template` accepts. */
  name: string;
  /** The Linux target architecture this template targets. */
  target: ArchId;
  /** One line, printed by `zero create --list-templates`. */
  summary: string;
  /** The ABI the project file names, and so the profile that bounds every range. */
  abi: string;
  /** The range the author edits. Its offset and capacity never move. */
  range_id: string;
  file_offset: number;
  capacity: number;
  /**
   * The image's leading bytes, copied to offset 0 of the new `app`. They are the
   * container: an ELF64 header and its program headers, never an instruction.
   */
  header_hex: string;
  /** The starter leaf, in the instruction-framed view an author reads. */
  leaf_hex: string;
  /** What the starter leaf does, in one line. */
  starter: string;
  /** `intent.md` for the project. */
  intent: string;
  /** `tests/public.json` for the project. */
  tests: string;
};

const ELF64_INTENT = [
  "# Intent",
  "",
  "This program reads up to 4096 bytes of stdin and prints one integer in decimal,",
  "followed by a newline, on stdout. It exits with status 0.",
  "",
  "Input is 0 to 4096 bytes. The program reads no more than that, allocates nothing, and",
  "finishes within 2000 ms.",
  "",
  "## Behavior",
  "",
  "Replace this paragraph with what this program prints for which input, in terms",
  "specific enough to decide edge cases.",
  "",
  "## Non-goals",
  "",
  "No arguments, no files, no network, and no output other than the one decimal line.",
  "",
  "## Rulings",
  "",
  "Empty input prints 0.",
  "",
].join("\n");

const ELF64_TESTS = [
  "{",
  '  "cases": []',
  "}",
  "",
].join("\n");

/**
 * The starter leaf returns the input length: `mov rax, rsi` then `ret`. It is the
 * smallest leaf the verifier accepts, so a new project passes `zero test` before the
 * author has written anything.
 */
const ELF64_LEAF = [
  "0000: 48 89 f0         ; mov rax, rsi  ; rax = len",
  "0003: c3               ; ret",
].join("\n");

/**
 * The first page of the image, authored field by field.
 *
 *   ELF header (64 bytes)
 *     e_ident     7f 'E' 'L' 'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT, zero padding
 *     e_type      3      ET_DYN: a position-independent executable
 *     e_machine   62     EM_X86_64
 *     e_version   1
 *     e_entry     0x401000, the first byte of the leaf range
 *     e_phoff     0x40
 *     e_shoff     0, no section headers
 *     e_ehsize    0x40, e_phentsize 0x38, e_phnum 2, e_shentsize 0x40
 *
 *   Program header 0  PT_LOAD, R   : file 0x0 into 0x0..0x200 at 0x400000
 *   Program header 1  PT_LOAD, RX  : file 0x1000 into 0x1000..0x1080 at 0x401000
 *
 * There is no PT_INTERP and no PT_DYNAMIC, so the image loads with no dynamic loader and
 * no relocation. Neither segment is writable, and no segment is both writable and
 * executable.
 */
const ELF64_HEADER = [
  "0000: 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  ; magic, class 2, LSB, current",
  "0010: 03 00 3e 00 01 00 00 00 00 10 40 00 00 00 00 00  ; ET_DYN, x86_64, entry 0x401000",
  "0020: 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; phoff 0x40, no sections",
  "0030: 00 00 00 00 40 00 38 00 02 00 40 00 00 00 00 00  ; ehsize 64, phentsize 56, phnum 2",
  "0040: 01 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00  ; PT_LOAD, R, offset 0",
  "0050: 00 00 40 00 00 00 00 00 00 00 40 00 00 00 00 00  ; vaddr 0x400000, paddr 0x400000",
  "0060: 00 02 00 00 00 00 00 00 00 02 00 00 00 00 00 00  ; filesz 0x200, memsz 0x200",
  "0070: 00 10 00 00 00 00 00 00 01 00 00 00 05 00 00 00  ; align 0x1000, PT_LOAD, RX",
  "0080: 00 10 00 00 00 00 00 00 00 10 40 00 00 00 00 00  ; offset 0x1000, vaddr 0x401000",
  "0090: 00 10 40 00 00 00 00 00 80 00 00 00 00 00 00 00  ; paddr 0x401000, filesz 0x80",
  "00a0: 80 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x80, align 0x1000",
  "00b0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; rest of the header page",
  "00c0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "00d0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "00e0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "00f0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "0100: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "0110: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "0120: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "0130: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "0140: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "0150: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "0160: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "0170: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "0180: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "0190: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "01a0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "01b0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "01c0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "01d0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "01e0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
  "01f0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; end of the header page",
].join("\n");

export const TEMPLATES: readonly Template[] = [
  {
    name: "elf64-pie",
    target: X86_64_ARCH.id,
    summary: "a static PIE ELF64 container with one leaf range, at 0x1000 with 128 bytes",
    abi: "zerolang-leaf-v1",
    range_id: "leaf_main",
    file_offset: 0x1000,
    capacity: 128,
    header_hex: ELF64_HEADER,
    leaf_hex: ELF64_LEAF,
    starter: "returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
  },
];

export function templatesForArch(arch: ArchDescriptor = DEFAULT_ARCH): Template[] {
  const out: Template[] = [];
  for (const template of TEMPLATES) {
    if (template.target === arch.id) {
      out.push(template);
    }
  }
  return out;
}

export function findTemplate(name: string, arch: ArchDescriptor = DEFAULT_ARCH): Template | null {
  for (const template of TEMPLATES) {
    if (template.name === name && template.target === arch.id) {
      return template;
    }
  }
  return null;
}

/** The container bytes a template copies to the start of `app`, or null when they are not hex. */
export function templateHeader(template: Template): number[] | null {
  const parsed = parseHexInput(template.header_hex);
  if (parsed.ok === false) {
    return null;
  }
  return parsed.bytes;
}

/** The starter leaf's bytes, or null when the constant is not hex. */
export function templateLeaf(template: Template): number[] | null {
  const parsed = parseHexInput(template.leaf_hex);
  if (parsed.ok === false) {
    return null;
  }
  return parsed.bytes;
}
