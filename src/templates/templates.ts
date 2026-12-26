/**
 * Starting images a project begins from.
 *
 * A template is the same artifacts the contract defines: a container, a pinned startup
 * envelope, a range placed inside the executable segment at a fixed offset and capacity,
 * the intent written, and a public suite that passes as shipped. Every byte of a template
 * is authored here, including the ELF64 header, program headers, and startup envelope;
 * nothing in this module assembles, synthesizes, or rewrites an instruction or header field.
 * `zero create --template` copies the bytes verbatim into the new project and publishes the
 * first revision.
 *
 * The `elf64-pie` layout, all of it page-aligned so the Linux loader maps each segment
 * relative to the chosen PIE load base with zero relocations:
 *
 *   0x0000  ELF header and four program headers  (R,  vaddr 0x0000, 0x120 bytes)
 *   0x1000  pinned PIE startup envelope          (RX, vaddr 0x1000, 147 bytes)
 *   0x1100  the leaf range, `leaf_main`          (RX, vaddr 0x1100, 128 bytes)
 *   0x2000  zero-initialized scratch segment     (RW, vaddr 0x2000, 0x2000 memsz)
 *   stack   non-executable PT_GNU_STACK          (RW)
 *
 * `e_entry` is 0x1000, the first byte of the pinned PIE envelope. The envelope reads up to
 * 4096 bytes of stdin into `envelope + 0x1000`, calls `leaf_main` at `envelope + 0x100`,
 * formats `rax` as signed decimal downward from `envelope + 0x2800`, writes it to stdout,
 * and exits with `exit_group(0)`. Uncovered executable bytes inside `[0x1000, 0x1400)` are
 * `0xCC` trap padding.
 */
import { AARCH64_ARCH, DEFAULT_ARCH, X86_64_ARCH, type ArchDescriptor, type ArchId } from "../arch/descriptor.ts";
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
  /** Optional zero-padded header length (e.g. `0x1000` to zero-initialize a `.rodata` descriptor at `0x0f00`). */
  header_pad_bytes?: number;
  /** File offset where the pinned startup envelope is copied, or null when unpinned. */
  envelope_offset: number | null;
  /** The pinned startup envelope bytes in hex, copied verbatim, or null when unpinned. */
  envelope_hex: string | null;
  /** Total byte length of the starting image. */
  image_size: number;
  /** The starter leaf, in the instruction-framed view an author reads. */
  leaf_hex: string;
  /** What the starter leaf does, in one line. */
  starter: string;
  /** `intent.md` for the project. */
  intent: string;
  /** `tests/public.json` for the project. */
  tests: string;
  /** Default `tests/fuzz.json` configuration for the project. */
  fuzz?: string;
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

const ELF64_FUZZ =
  "{\n" +
  '  "schema": "zerolang-fuzz-v1",\n' +
  '  "seed": 1,\n' +
  '  "iterations": 200,\n' +
  '  "max_input": 4096,\n' +
  '  "argv": [],\n' +
  '  "allow_syscalls": "leaf"\n' +
  "}\n";

/**
 * The starter leaf returns the input length: `mov rax, rsi` then `ret`. It is the
 * smallest leaf the verifier accepts, so a new project passes `zero test` before the
 * author has written anything.
 */
const ELF64_AVX2_HEADER = [
  "0000: 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  ; magic, class 2, LSB, current",
  "0010: 03 00 3e 00 01 00 00 00 00 10 00 00 00 00 00 00  ; ET_DYN, x86_64, entry 0x1000",
  "0020: 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; phoff 0x40, no sections",
  "0030: 00 00 00 00 40 00 38 00 05 00 40 00 00 00 00 00  ; ehsize 64, phentsize 56, phnum 5",
  "0040: 01 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00  ; PH0: PT_LOAD, R, offset 0",
  "0050: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; vaddr 0x0, paddr 0x0",
  "0060: 78 01 00 00 00 00 00 00 78 01 00 00 00 00 00 00  ; filesz 0x178, memsz 0x178",
  "0070: 00 10 00 00 00 00 00 00 01 00 00 00 05 00 00 00  ; align 0x1000 | PH1: PT_LOAD, RX",
  "0080: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; offset 0x1000, vaddr 0x1000",
  "0090: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; paddr 0x1000, filesz 0x1000",
  "00a0: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x1000, align 0x1000",
  "00b0: 01 00 00 00 06 00 00 00 00 20 00 00 00 00 00 00  ; PH2: PT_LOAD, RW, offset 0x2000",
  "00c0: 00 20 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; vaddr 0x2000, paddr 0x2000",
  "00d0: 00 00 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; filesz 0x0, memsz 0x2000",
  "00e0: 00 10 00 00 00 00 00 00 51 e5 74 64 06 00 00 00  ; align 0x1000 | PH3: PT_GNU_STACK, RW",
  "00f0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; offset 0, vaddr 0",
  "0100: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; paddr 0, filesz 0",
  "0110: 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00  ; memsz 0, align 0x10",
  "0120: 53 e5 74 64 04 00 00 00 58 01 00 00 00 00 00 00  ; PH4: PT_GNU_PROPERTY, R, offset 0x158",
  "0130: 58 01 00 00 00 00 00 00 58 01 00 00 00 00 00 00  ; vaddr 0x158, paddr 0x158",
  "0140: 20 00 00 00 00 00 00 00 20 00 00 00 00 00 00 00  ; filesz 0x20, memsz 0x20",
  "0150: 08 00 00 00 00 00 00 00 04 00 00 00 10 00 00 00  ; align 8 | note namesz 4, descsz 16",
  "0160: 05 00 00 00 47 4e 55 00 02 80 00 c0 04 00 00 00  ; type 5, GNU\\0, X86_ISA_1_NEEDED, len 4",
  "0170: 04 00 00 00 00 00 00 00                          ; x86-64-v3, 8-byte pad",
].join("\n");

const ELF64_AVX2_CET_HEADER = [
  "0000: 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  ; magic, class 2, LSB, current",
  "0010: 03 00 3e 00 01 00 00 00 00 20 00 00 00 00 00 00  ; ET_DYN, x86_64, entry 0x2000",
  "0020: 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; phoff 0x40, no sections",
  "0030: 00 00 00 00 40 00 38 00 05 00 40 00 00 00 00 00  ; ehsize 64, phentsize 56, phnum 5",
  "0040: 01 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00  ; PH0: PT_LOAD, R, offset 0",
  "0050: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; vaddr 0x0, paddr 0x0",
  "0060: 88 01 00 00 00 00 00 00 88 01 00 00 00 00 00 00  ; filesz 0x188, memsz 0x188",
  "0070: 00 10 00 00 00 00 00 00 01 00 00 00 05 00 00 00  ; align 0x1000 | PH1: PT_LOAD, RX",
  "0080: 00 10 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; offset 0x1000, vaddr 0x2000",
  "0090: 00 20 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; paddr 0x2000, filesz 0x1000",
  "00a0: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x1000, align 0x1000",
  "00b0: 01 00 00 00 06 00 00 00 00 20 00 00 00 00 00 00  ; PH2: PT_LOAD, RW, offset 0x2000",
  "00c0: 00 40 00 00 00 00 00 00 00 40 00 00 00 00 00 00  ; vaddr 0x4000, paddr 0x4000",
  "00d0: 00 00 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; filesz 0x0, memsz 0x2000",
  "00e0: 00 10 00 00 00 00 00 00 51 e5 74 64 06 00 00 00  ; align 0x1000 | PH3: PT_GNU_STACK, RW",
  "00f0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; offset 0, vaddr 0",
  "0100: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; paddr 0, filesz 0",
  "0110: 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00  ; memsz 0, align 0x10",
  "0120: 53 e5 74 64 04 00 00 00 58 01 00 00 00 00 00 00  ; PH4: PT_GNU_PROPERTY, R, offset 0x158",
  "0130: 58 01 00 00 00 00 00 00 58 01 00 00 00 00 00 00  ; vaddr 0x158, paddr 0x158",
  "0140: 30 00 00 00 00 00 00 00 30 00 00 00 00 00 00 00  ; filesz 0x30, memsz 0x30",
  "0150: 08 00 00 00 00 00 00 00 04 00 00 00 20 00 00 00  ; align 8 | note namesz 4, descsz 32",
  "0160: 05 00 00 00 47 4e 55 00 02 00 00 c0 04 00 00 00  ; type 5, GNU\\0, X86_FEATURE_1_AND, len 4",
  "0170: 03 00 00 00 00 00 00 00 02 80 00 c0 04 00 00 00  ; IBT | SHSTK, pad | X86_ISA_1_NEEDED, len 4",
  "0180: 04 00 00 00 00 00 00 00                          ; x86-64-v3, 8-byte pad",
].join("\n");

const ELF64_PIE_AVX2_ENVELOPE = [
  "0000: 31 c0                ; xor eax, eax",
  "0002: 0f a2                ; cpuid",
  "0004: 83 f8 07             ; cmp eax, 7",
  "0007: 72 45                ; jb 0x4e",
  "0009: b8 01 00 00 00       ; mov eax, 1",
  "000e: 0f a2                ; cpuid",
  "0010: 81 e1 01 12 d8 18    ; and ecx, 0x18d81201",
  "0016: 81 f9 01 12 d8 18    ; cmp ecx, 0x18d81201",
  "001c: 75 30                ; jne 0x4e",
  "001e: 31 c9                ; xor ecx, ecx",
  "0020: 0f 01 d0             ; xgetbv",
  "0023: 83 e0 06             ; and eax, 6",
  "0026: 83 f8 06             ; cmp eax, 6",
  "0029: 75 23                ; jne 0x4e",
  "002b: b8 07 00 00 00       ; mov eax, 7",
  "0030: 31 c9                ; xor ecx, ecx",
  "0032: 0f a2                ; cpuid",
  "0034: 81 e3 28 01 00 00    ; and ebx, 0x00000128",
  "003a: 81 fb 28 01 00 00    ; cmp ebx, 0x00000128",
  "0040: 75 0c                ; jne 0x4e",
  "0042: b8 01 00 00 80       ; mov eax, 0x80000001",
  "0047: 0f a2                ; cpuid",
  "0049: f6 c1 20             ; test cl, 0x20",
  "004c: 75 0c                ; jne 0x5a",
  "004e: bf 7e 00 00 00       ; mov edi, 126",
  "0053: b8 e7 00 00 00       ; mov eax, 231",
  "0058: 0f 05                ; syscall ; exit_group",
  "005a: 31 c0                ; xor eax, eax",
  "005c: 31 ff                ; xor edi, edi",
  "005e: 48 8d 35 9b 0f 00 00 ; lea rsi, [rip+0x0f9b] ; stdin buf at vaddr 0x2000",
  "0065: ba 00 10 00 00       ; mov edx, 4096",
  "006a: 0f 05                ; syscall ; read",
  "006c: 48 89 c6             ; mov rsi, rax",
  "006f: 48 85 c0             ; test rax, rax",
  "0072: 79 02                ; jns +2",
  "0074: 31 f6                ; xor esi, esi",
  "0076: 48 8d 3d 83 0f 00 00 ; lea rdi, [rip+0x0f83] ; stdin buf at vaddr 0x2000",
  "007d: e8 7e 00 00 00       ; call +0x7e ; leaf_main at +0x100 (vaddr 0x1100)",
  "0082: 48 89 c3             ; mov rbx, rax",
  "0085: 45 31 c0             ; xor r8d, r8d",
  "0088: 48 85 db             ; test rbx, rbx",
  "008b: 79 09                ; jns +9",
  "008d: 48 f7 db             ; neg rbx",
  "0090: 41 b8 01 00 00 00    ; mov r8d, 1",
  "0096: 48 8d 3d 63 27 00 00 ; lea rdi, [rip+0x2763] ; out end at vaddr 0x3800",
  "009d: c6 07 0a             ; mov byte [rdi], 0x0a",
  "00a0: 49 89 fa             ; mov r10, rdi",
  "00a3: 41 b9 0a 00 00 00    ; mov r9d, 10",
  "00a9: 48 89 d8             ; mov rax, rbx",
  "00ac: 31 d2                ; xor edx, edx",
  "00ae: 49 f7 f1             ; div r9",
  "00b1: 80 c2 30             ; add dl, 0x30",
  "00b4: 48 ff cf             ; dec rdi",
  "00b7: 88 17                ; mov [rdi], dl",
  "00b9: 48 89 c3             ; mov rbx, rax",
  "00bc: 48 85 db             ; test rbx, rbx",
  "00bf: 75 e8                ; jnz -24",
  "00c1: 45 85 c0             ; test r8d, r8d",
  "00c4: 74 06                ; jz +6",
  "00c6: 48 ff cf             ; dec rdi",
  "00c9: c6 07 2d             ; mov byte [rdi], 0x2d",
  "00cc: 48 89 fe             ; mov rsi, rdi",
  "00cf: 4c 89 d2             ; mov rdx, r10",
  "00d2: 48 29 fa             ; sub rdx, rdi",
  "00d5: 48 ff c2             ; inc rdx",
  "00d8: bf 01 00 00 00       ; mov edi, 1",
  "00dd: b8 01 00 00 00       ; mov eax, 1",
  "00e2: 0f 05                ; syscall ; write",
  "00e4: 31 ff                ; xor edi, edi",
  "00e6: b8 e7 00 00 00       ; mov eax, 231",
  "00eb: 0f 05                ; syscall ; exit_group",
].join("\n");

const ELF64_PIE_AVX2_CET_ENVELOPE = [
  "0000: f3 0f 1e fa          ; endbr64",
  "0004: 31 c0                ; xor eax, eax",
  "0006: 0f a2                ; cpuid",
  "0008: 83 f8 07             ; cmp eax, 7",
  "000b: 72 45                ; jb 0x52",
  "000d: b8 01 00 00 00       ; mov eax, 1",
  "0012: 0f a2                ; cpuid",
  "0014: 81 e1 01 12 d8 18    ; and ecx, 0x18d81201",
  "001a: 81 f9 01 12 d8 18    ; cmp ecx, 0x18d81201",
  "0020: 75 30                ; jne 0x52",
  "0022: 31 c9                ; xor ecx, ecx",
  "0024: 0f 01 d0             ; xgetbv",
  "0027: 83 e0 06             ; and eax, 6",
  "002a: 83 f8 06             ; cmp eax, 6",
  "002d: 75 23                ; jne 0x52",
  "002f: b8 07 00 00 00       ; mov eax, 7",
  "0034: 31 c9                ; xor ecx, ecx",
  "0036: 0f a2                ; cpuid",
  "0038: 81 e3 28 01 00 00    ; and ebx, 0x00000128",
  "003e: 81 fb 28 01 00 00    ; cmp ebx, 0x00000128",
  "0044: 75 0c                ; jne 0x52",
  "0046: b8 01 00 00 80       ; mov eax, 0x80000001",
  "004b: 0f a2                ; cpuid",
  "004d: f6 c1 20             ; test cl, 0x20",
  "0050: 75 0c                ; jne 0x5e",
  "0052: bf 7e 00 00 00       ; mov edi, 126",
  "0057: b8 e7 00 00 00       ; mov eax, 231",
  "005c: 0f 05                ; syscall ; exit_group",
  "005e: 31 c0                ; xor eax, eax",
  "0060: 31 ff                ; xor edi, edi",
  "0062: 48 8d 35 97 1f 00 00 ; lea rsi, [rip+0x1f97] ; stdin buf at vaddr 0x4000",
  "0069: ba 00 10 00 00       ; mov edx, 4096",
  "006e: 0f 05                ; syscall ; read",
  "0070: 48 89 c6             ; mov rsi, rax",
  "0073: 48 85 c0             ; test rax, rax",
  "0076: 79 02                ; jns +2",
  "0078: 31 f6                ; xor esi, esi",
  "007a: 48 8d 3d 7f 1f 00 00 ; lea rdi, [rip+0x1f7f] ; stdin buf at vaddr 0x4000",
  "0081: e8 7a 00 00 00       ; call +0x7a ; leaf_main at +0x100 (vaddr 0x2100)",
  "0086: 48 89 c3             ; mov rbx, rax",
  "0089: 45 31 c0             ; xor r8d, r8d",
  "008c: 48 85 db             ; test rbx, rbx",
  "008f: 79 09                ; jns +9",
  "0091: 48 f7 db             ; neg rbx",
  "0094: 41 b8 01 00 00 00    ; mov r8d, 1",
  "009a: 48 8d 3d 5f 37 00 00 ; lea rdi, [rip+0x375f] ; out end at vaddr 0x5800",
  "00a1: c6 07 0a             ; mov byte [rdi], 0x0a",
  "00a4: 49 89 fa             ; mov r10, rdi",
  "00a7: 41 b9 0a 00 00 00    ; mov r9d, 10",
  "00ad: 48 89 d8             ; mov rax, rbx",
  "00b0: 31 d2                ; xor edx, edx",
  "00b2: 49 f7 f1             ; div r9",
  "00b5: 80 c2 30             ; add dl, 0x30",
  "00b8: 48 ff cf             ; dec rdi",
  "00bb: 88 17                ; mov [rdi], dl",
  "00bd: 48 89 c3             ; mov rbx, rax",
  "00c0: 48 85 db             ; test rbx, rbx",
  "00c3: 75 e8                ; jnz -24",
  "00c5: 45 85 c0             ; test r8d, r8d",
  "00c8: 74 06                ; jz +6",
  "00ca: 48 ff cf             ; dec rdi",
  "00cd: c6 07 2d             ; mov byte [rdi], 0x2d",
  "00d0: 48 89 fe             ; mov rsi, rdi",
  "00d3: 4c 89 d2             ; mov rdx, r10",
  "00d6: 48 29 fa             ; sub rdx, rdi",
  "00d9: 48 ff c2             ; inc rdx",
  "00dc: bf 01 00 00 00       ; mov edi, 1",
  "00e1: b8 01 00 00 00       ; mov eax, 1",
  "00e6: 0f 05                ; syscall ; write",
  "00e8: 31 ff                ; xor edi, edi",
  "00ea: b8 e7 00 00 00       ; mov eax, 231",
  "00ef: 0f 05                ; syscall ; exit_group",
].join("\n");

const ELF64_AVX2_LEAF = [
  "0000: c5 f8 77 ; vzeroupper",
  "0003: 48 89 f0 ; mov rax, rsi",
  "0006: c3       ; ret",
  "",
].join("\n");

const ELF64_AVX2_CET_LEAF = [
  "0000: f3 0f 1e fa ; endbr64",
  "0004: c5 f8 77    ; vzeroupper",
  "0007: 48 89 f0    ; mov rax, rsi",
  "000a: c3          ; ret",
  "",
].join("\n");

const ELF64_AVX512_HEADER = ELF64_AVX2_HEADER.replace(
  "0170: 04 00 00 00 00 00 00 00                          ; x86-64-v3, 8-byte pad",
  "0170: 08 00 00 00 00 00 00 00                          ; x86-64-v4, 8-byte pad",
);

const ELF64_AVX512_CET_HEADER = ELF64_AVX2_CET_HEADER.replace(
  "0180: 04 00 00 00 00 00 00 00                          ; x86-64-v3, 8-byte pad",
  "0180: 08 00 00 00 00 00 00 00                          ; x86-64-v4, 8-byte pad",
);

const ELF64_PIE_AVX512_ENVELOPE = [
  "0000: 31 c0                ; xor eax, eax",
  "0002: 0f a2                ; cpuid",
  "0004: 83 f8 07             ; cmp eax, 7",
  "0007: 72 43                ; jb 0x4c",
  "0009: b8 01 00 00 00       ; mov eax, 1",
  "000e: 0f a2                ; cpuid",
  "0010: 81 e1 01 12 d8 18    ; and ecx, 0x18d81201",
  "0016: 81 f9 01 12 d8 18    ; cmp ecx, 0x18d81201",
  "001c: 75 2e                ; jne 0x4c",
  "001e: 31 c9                ; xor ecx, ecx",
  "0020: 0f 01 d0             ; xgetbv",
  "0023: 24 e6                ; and al, 0xe6 ; XMM|YMM|opmask|ZMM_Hi256|Hi16_ZMM",
  "0025: 3c e6                ; cmp al, 0xe6",
  "0027: 75 23                ; jne 0x4c",
  "0029: b8 07 00 00 00       ; mov eax, 7",
  "002e: 31 c9                ; xor ecx, ecx",
  "0030: 0f a2                ; cpuid",
  "0032: 81 e3 28 01 03 d0    ; and ebx, 0xd0030128 ; BMI1|AVX2|BMI2|AVX512F/DQ/CD/BW/VL",
  "0038: 81 fb 28 01 03 d0    ; cmp ebx, 0xd0030128",
  "003e: 75 0c                ; jne 0x4c",
  "0040: b8 01 00 00 80       ; mov eax, 0x80000001",
  "0045: 0f a2                ; cpuid",
  "0047: f6 c1 20             ; test cl, 0x20",
  "004a: 75 0c                ; jne 0x58",
  "004c: bf 7e 00 00 00       ; mov edi, 126",
  "0051: b8 e7 00 00 00       ; mov eax, 231",
  "0056: 0f 05                ; syscall ; exit_group",
  "0058: 31 c0                ; xor eax, eax",
  "005a: 31 ff                ; xor edi, edi",
  "005c: 48 8d 35 9d 0f 00 00 ; lea rsi, [rip+0x0f9d] ; stdin buf at vaddr 0x2000",
  "0063: ba 00 10 00 00       ; mov edx, 4096",
  "0068: 0f 05                ; syscall ; read",
  "006a: 48 89 c6             ; mov rsi, rax",
  "006d: 48 85 c0             ; test rax, rax",
  "0070: 79 02                ; jns +2",
  "0072: 31 f6                ; xor esi, esi",
  "0074: 48 8d 3d 85 0f 00 00 ; lea rdi, [rip+0x0f85] ; stdin buf at vaddr 0x2000",
  "007b: e8 80 00 00 00       ; call +0x80 ; leaf_main at +0x100 (vaddr 0x1100)",
  "0080: 48 89 c3             ; mov rbx, rax",
  "0083: 45 31 c0             ; xor r8d, r8d",
  "0086: 48 85 db             ; test rbx, rbx",
  "0089: 79 09                ; jns +9",
  "008b: 48 f7 db             ; neg rbx",
  "008e: 41 b8 01 00 00 00    ; mov r8d, 1",
  "0094: 48 8d 3d 65 27 00 00 ; lea rdi, [rip+0x2765] ; out end at vaddr 0x3800",
  "009b: c6 07 0a             ; mov byte [rdi], 0x0a",
  "009e: 49 89 fa             ; mov r10, rdi",
  "00a1: 41 b9 0a 00 00 00    ; mov r9d, 10",
  "00a7: 48 89 d8             ; mov rax, rbx",
  "00aa: 31 d2                ; xor edx, edx",
  "00ac: 49 f7 f1             ; div r9",
  "00af: 80 c2 30             ; add dl, 0x30",
  "00b2: 48 ff cf             ; dec rdi",
  "00b5: 88 17                ; mov [rdi], dl",
  "00b7: 48 89 c3             ; mov rbx, rax",
  "00ba: 48 85 db             ; test rbx, rbx",
  "00bd: 75 e8                ; jne -24",
  "00bf: 45 85 c0             ; test r8d, r8d",
  "00c2: 74 06                ; je +6",
  "00c4: 48 ff cf             ; dec rdi",
  "00c7: c6 07 2d             ; mov byte [rdi], '-'",
  "00ca: 48 89 fe             ; mov rsi, rdi",
  "00cd: 4c 89 d2             ; mov rdx, r10",
  "00d0: 48 29 fa             ; sub rdx, rdi",
  "00d3: 48 ff c2             ; inc rdx",
  "00d6: bf 01 00 00 00       ; mov edi, 1",
  "00db: b8 01 00 00 00       ; mov eax, 1",
  "00e0: 0f 05                ; syscall ; write",
  "00e2: 31 ff                ; xor edi, edi",
  "00e4: b8 e7 00 00 00       ; mov eax, 231",
  "00e9: 0f 05                ; syscall ; exit_group",
].join("\n");

const ELF64_PIE_AVX512_CET_ENVELOPE = [
  "0000: f3 0f 1e fa          ; endbr64",
  "0004: 31 c0                ; xor eax, eax",
  "0006: 0f a2                ; cpuid",
  "0008: 83 f8 07             ; cmp eax, 7",
  "000b: 72 43                ; jb 0x50",
  "000d: b8 01 00 00 00       ; mov eax, 1",
  "0012: 0f a2                ; cpuid",
  "0014: 81 e1 01 12 d8 18    ; and ecx, 0x18d81201",
  "001a: 81 f9 01 12 d8 18    ; cmp ecx, 0x18d81201",
  "0020: 75 2e                ; jne 0x50",
  "0022: 31 c9                ; xor ecx, ecx",
  "0024: 0f 01 d0             ; xgetbv",
  "0027: 24 e6                ; and al, 0xe6 ; XMM|YMM|opmask|ZMM_Hi256|Hi16_ZMM",
  "0029: 3c e6                ; cmp al, 0xe6",
  "002b: 75 23                ; jne 0x50",
  "002d: b8 07 00 00 00       ; mov eax, 7",
  "0032: 31 c9                ; xor ecx, ecx",
  "0034: 0f a2                ; cpuid",
  "0036: 81 e3 28 01 03 d0    ; and ebx, 0xd0030128 ; BMI1|AVX2|BMI2|AVX512F/DQ/CD/BW/VL",
  "003c: 81 fb 28 01 03 d0    ; cmp ebx, 0xd0030128",
  "0042: 75 0c                ; jne 0x50",
  "0044: b8 01 00 00 80       ; mov eax, 0x80000001",
  "0049: 0f a2                ; cpuid",
  "004b: f6 c1 20             ; test cl, 0x20",
  "004e: 75 0c                ; jne 0x5c",
  "0050: bf 7e 00 00 00       ; mov edi, 126",
  "0055: b8 e7 00 00 00       ; mov eax, 231",
  "005a: 0f 05                ; syscall ; exit_group",
  "005c: 31 c0                ; xor eax, eax",
  "005e: 31 ff                ; xor edi, edi",
  "0060: 48 8d 35 99 1f 00 00 ; lea rsi, [rip+0x1f99] ; stdin buf at vaddr 0x4000",
  "0067: ba 00 10 00 00       ; mov edx, 4096",
  "006c: 0f 05                ; syscall ; read",
  "006e: 48 89 c6             ; mov rsi, rax",
  "0071: 48 85 c0             ; test rax, rax",
  "0074: 79 02                ; jns +2",
  "0076: 31 f6                ; xor esi, esi",
  "0078: 48 8d 3d 81 1f 00 00 ; lea rdi, [rip+0x1f81] ; stdin buf at vaddr 0x4000",
  "007f: e8 7c 00 00 00       ; call +0x7c ; leaf_main at +0x100 (vaddr 0x2100)",
  "0084: 48 89 c3             ; mov rbx, rax",
  "0087: 45 31 c0             ; xor r8d, r8d",
  "008a: 48 85 db             ; test rbx, rbx",
  "008d: 79 09                ; jns +9",
  "008f: 48 f7 db             ; neg rbx",
  "0092: 41 b8 01 00 00 00    ; mov r8d, 1",
  "0098: 48 8d 3d 61 37 00 00 ; lea rdi, [rip+0x3761] ; out end at vaddr 0x5800",
  "009f: c6 07 0a             ; mov byte [rdi], 0x0a",
  "00a2: 49 89 fa             ; mov r10, rdi",
  "00a5: 41 b9 0a 00 00 00    ; mov r9d, 10",
  "00ab: 48 89 d8             ; mov rax, rbx",
  "00ae: 31 d2                ; xor edx, edx",
  "00b0: 49 f7 f1             ; div r9",
  "00b3: 80 c2 30             ; add dl, 0x30",
  "00b6: 48 ff cf             ; dec rdi",
  "00b9: 88 17                ; mov [rdi], dl",
  "00bb: 48 89 c3             ; mov rbx, rax",
  "00be: 48 85 db             ; test rbx, rbx",
  "00c1: 75 e8                ; jne -24",
  "00c3: 45 85 c0             ; test r8d, r8d",
  "00c6: 74 06                ; je +6",
  "00c8: 48 ff cf             ; dec rdi",
  "00cb: c6 07 2d             ; mov byte [rdi], '-'",
  "00ce: 48 89 fe             ; mov rsi, rdi",
  "00d1: 4c 89 d2             ; mov rdx, r10",
  "00d4: 48 29 fa             ; sub rdx, rdi",
  "00d7: 48 ff c2             ; inc rdx",
  "00da: bf 01 00 00 00       ; mov edi, 1",
  "00df: b8 01 00 00 00       ; mov eax, 1",
  "00e4: 0f 05                ; syscall ; write",
  "00e6: 31 ff                ; xor edi, edi",
  "00e8: b8 e7 00 00 00       ; mov eax, 231",
  "00ed: 0f 05                ; syscall ; exit_group",
].join("\n");

const ELF64_AVX512_LEAF = [
  "0000: 62 f1 7d 48 ef c0 ; vpxord zmm0, zmm0, zmm0",
  "0006: c5 f8 77          ; vzeroupper",
  "0009: 48 89 f0          ; mov rax, rsi",
  "000c: c3                ; ret",
  "",
].join("\n");

const ELF64_AVX512_CET_LEAF = [
  "0000: f3 0f 1e fa       ; endbr64",
  "0004: 62 f1 7d 48 ef c0 ; vpxord zmm0, zmm0, zmm0",
  "000a: c5 f8 77          ; vzeroupper",
  "000d: 48 89 f0          ; mov rax, rsi",
  "0010: c3                ; ret",
  "",
].join("\n");

const ELF64_LEAF = [
  "0000: 48 89 f0         ; mov rax, rsi  ; rax = len",
  "0003: c3               ; ret",
].join("\n");

/**
 * The first 0x120 bytes of the static PIE ELF64 image, authored field by field.
 *
 *   ELF header (64 bytes)
 *     e_ident     7f 'E' 'L' 'F', ELFCLASS64, ELFDATA2LSB, EV_CURRENT, zero padding
 *     e_type      3      ET_DYN: a static position-independent executable
 *     e_machine   62     EM_X86_64
 *     e_version   1
 *     e_entry     0x1000, the first byte of the pinned PIE startup envelope
 *     e_phoff     0x40
 *     e_shoff     0, no section headers
 *     e_ehsize    0x40, e_phentsize 0x38, e_phnum 4, e_shentsize 0x40
 *
 *   Program header 0  PT_LOAD, R        : file 0x0..0x120 at vaddr 0x0
 *   Program header 1  PT_LOAD, RX       : file 0x1000..0x1400 at vaddr 0x1000
 *   Program header 2  PT_LOAD, RW       : file 0x2000 (filesz 0, memsz 0x2000) at vaddr 0x2000
 *   Program header 3  PT_GNU_STACK, RW  : non-executable stack
 *
 * There is no PT_INTERP and no PT_DYNAMIC, so the image loads with no dynamic loader and
 * zero relocations. Every PT_LOAD segment is strictly W^X and page-aligned.
 */
const ELF64_HEADER = [
  "0000: 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  ; magic, class 2, LSB, current",
  "0010: 03 00 3e 00 01 00 00 00 00 10 00 00 00 00 00 00  ; ET_DYN, x86_64, entry 0x1000",
  "0020: 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; phoff 0x40, no sections",
  "0030: 00 00 00 00 40 00 38 00 04 00 40 00 00 00 00 00  ; ehsize 64, phentsize 56, phnum 4",
  "0040: 01 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00  ; PH0: PT_LOAD, R, offset 0",
  "0050: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; vaddr 0x0, paddr 0x0",
  "0060: 20 01 00 00 00 00 00 00 20 01 00 00 00 00 00 00  ; filesz 0x120, memsz 0x120",
  "0070: 00 10 00 00 00 00 00 00 01 00 00 00 05 00 00 00  ; align 0x1000 | PH1: PT_LOAD, RX",
  "0080: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; offset 0x1000, vaddr 0x1000",
  "0090: 00 10 00 00 00 00 00 00 00 04 00 00 00 00 00 00  ; paddr 0x1000, filesz 0x400",
  "00a0: 00 04 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x400, align 0x1000",
  "00b0: 01 00 00 00 06 00 00 00 00 20 00 00 00 00 00 00  ; PH2: PT_LOAD, RW, offset 0x2000",
  "00c0: 00 20 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; vaddr 0x2000, paddr 0x2000",
  "00d0: 00 00 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; filesz 0x0, memsz 0x2000",
  "00e0: 00 10 00 00 00 00 00 00 51 e5 74 64 06 00 00 00  ; align 0x1000 | PH3: PT_GNU_STACK, RW",
  "00f0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; offset 0, vaddr 0",
  "0100: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; paddr 0, filesz 0",
  "0110: 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00  ; memsz 0, align 0x10",
].join("\n");

const ELF64_SIMD_HEADER = [
  "0000: 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  ; magic, class 2, LSB, current",
  "0010: 03 00 3e 00 01 00 00 00 00 10 00 00 00 00 00 00  ; ET_DYN, x86_64, entry 0x1000",
  "0020: 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; phoff 0x40, no sections",
  "0030: 00 00 00 00 40 00 38 00 04 00 40 00 00 00 00 00  ; ehsize 64, phentsize 56, phnum 4",
  "0040: 01 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00  ; PH0: PT_LOAD, R, offset 0",
  "0050: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; vaddr 0x0, paddr 0x0",
  "0060: 20 01 00 00 00 00 00 00 20 01 00 00 00 00 00 00  ; filesz 0x120, memsz 0x120",
  "0070: 00 10 00 00 00 00 00 00 01 00 00 00 05 00 00 00  ; align 0x1000 | PH1: PT_LOAD, RX",
  "0080: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; offset 0x1000, vaddr 0x1000",
  "0090: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; paddr 0x1000, filesz 0x1000",
  "00a0: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x1000, align 0x1000",
  "00b0: 01 00 00 00 06 00 00 00 00 20 00 00 00 00 00 00  ; PH2: PT_LOAD, RW, offset 0x2000",
  "00c0: 00 20 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; vaddr 0x2000, paddr 0x2000",
  "00d0: 00 00 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; filesz 0x0, memsz 0x2000",
  "00e0: 00 10 00 00 00 00 00 00 51 e5 74 64 06 00 00 00  ; align 0x1000 | PH3: PT_GNU_STACK, RW",
  "00f0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; offset 0, vaddr 0",
  "0100: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; paddr 0, filesz 0",
  "0110: 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00  ; memsz 0, align 0x10",
].join("\n");

/**
 * The pinned v1 static PIE startup envelope (147 bytes), authored instruction by instruction.
 * Matches `PIE_ENVELOPE_HEX` and `PIE_ENVELOPE_SHA256` in `src/verify/elf.ts`.
 */
const ELF64_PIE_ENVELOPE = [
  "0000: 31 c0                ; xor eax, eax",
  "0002: 31 ff                ; xor edi, edi",
  "0004: 48 8d 35 f5 0f 00 00 ; lea rsi, [rip+0x0ff5] ; stdin buf at +0x1000",
  "000b: ba 00 10 00 00       ; mov edx, 4096",
  "0010: 0f 05                ; syscall ; read",
  "0012: 48 89 c6             ; mov rsi, rax",
  "0015: 48 85 c0             ; test rax, rax",
  "0018: 79 02                ; jns +2",
  "001a: 31 f6                ; xor esi, esi",
  "001c: 48 8d 3d dd 0f 00 00 ; lea rdi, [rip+0x0fdd] ; stdin buf at +0x1000",
  "0023: e8 d8 00 00 00       ; call +0xd8 ; leaf_main at +0x100",
  "0028: 48 89 c3             ; mov rbx, rax",
  "002b: 45 31 c0             ; xor r8d, r8d",
  "002e: 48 85 db             ; test rbx, rbx",
  "0031: 79 09                ; jns +9",
  "0033: 48 f7 db             ; neg rbx",
  "0036: 41 b8 01 00 00 00    ; mov r8d, 1",
  "003c: 48 8d 3d bd 27 00 00 ; lea rdi, [rip+0x27bd] ; out end at +0x2800",
  "0043: c6 07 0a             ; mov byte [rdi], 0x0a",
  "0046: 49 89 fa             ; mov r10, rdi",
  "0049: 41 b9 0a 00 00 00    ; mov r9d, 10",
  "004f: 48 89 d8             ; mov rax, rbx",
  "0052: 31 d2                ; xor edx, edx",
  "0054: 49 f7 f1             ; div r9",
  "0057: 80 c2 30             ; add dl, 0x30",
  "005a: 48 ff cf             ; dec rdi",
  "005d: 88 17                ; mov [rdi], dl",
  "005f: 48 89 c3             ; mov rbx, rax",
  "0062: 48 85 db             ; test rbx, rbx",
  "0065: 75 e8                ; jnz -24",
  "0067: 45 85 c0             ; test r8d, r8d",
  "006a: 74 06                ; jz +6",
  "006c: 48 ff cf             ; dec rdi",
  "006f: c6 07 2d             ; mov byte [rdi], 0x2d",
  "0072: 48 89 fe             ; mov rsi, rdi",
  "0075: 4c 89 d2             ; mov rdx, r10",
  "0078: 48 29 fa             ; sub rdx, rdi",
  "007b: 48 ff c2             ; inc rdx",
  "007e: bf 01 00 00 00       ; mov edi, 1",
  "0083: b8 01 00 00 00       ; mov eax, 1",
  "0088: 0f 05                ; syscall ; write",
  "008a: 31 ff                ; xor edi, edi",
  "008c: b8 e7 00 00 00       ; mov eax, 231",
  "0091: 0f 05                ; syscall ; exit_group",
].join("\n");

/**
 * The first 0x178 bytes of the CET-hardened static PIE ELF64 image (`elf64-pie-cet`),
 * authored field by field with 4 KiB unmapped virtual guard gaps between every adjacent
 * `PT_LOAD` segment and a `PT_GNU_PROPERTY` note declaring Intel CET `IBT | SHSTK`.
 *
 *   PH0  PT_LOAD, R         : file 0x0..0x178 at vaddr 0x0     (header + 5 phdrs + 32 B CET note)
 *   gap  unmapped           : vaddr 0x1000..0x2000             (4 KiB guard page)
 *   PH1  PT_LOAD, RX        : file 0x1000..0x1400 at vaddr 0x2000
 *   gap  unmapped           : vaddr 0x3000..0x4000             (4 KiB guard page)
 *   PH2  PT_LOAD, RW        : file 0x2000 (filesz 0, memsz 0x2000) at vaddr 0x4000
 *   PH3  PT_GNU_STACK, RW   : non-executable stack
 *   PH4  PT_GNU_PROPERTY, R : file 0x158..0x178 at vaddr 0x158 (NT_GNU_PROPERTY_TYPE_0, IBT | SHSTK)
 */
const ELF64_CET_HEADER =
  "0000: 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  ; magic, class 2, LSB, current\n" +
  "0010: 03 00 3e 00 01 00 00 00 00 20 00 00 00 00 00 00  ; ET_DYN, x86_64, entry 0x2000\n" +
  "0020: 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; phoff 0x40, no sections\n" +
  "0030: 00 00 00 00 40 00 38 00 05 00 40 00 00 00 00 00  ; ehsize 64, phentsize 56, phnum 5\n" +
  "0040: 01 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00  ; PH0: PT_LOAD, R, offset 0\n" +
  "0050: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; vaddr 0x0, paddr 0x0\n" +
  "0060: 78 01 00 00 00 00 00 00 78 01 00 00 00 00 00 00  ; filesz 0x178, memsz 0x178\n" +
  "0070: 00 10 00 00 00 00 00 00 01 00 00 00 05 00 00 00  ; align 0x1000 | PH1: PT_LOAD, RX\n" +
  "0080: 00 10 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; offset 0x1000, vaddr 0x2000\n" +
  "0090: 00 20 00 00 00 00 00 00 00 04 00 00 00 00 00 00  ; paddr 0x2000, filesz 0x400\n" +
  "00a0: 00 04 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x400, align 0x1000\n" +
  "00b0: 01 00 00 00 06 00 00 00 00 20 00 00 00 00 00 00  ; PH2: PT_LOAD, RW, offset 0x2000\n" +
  "00c0: 00 40 00 00 00 00 00 00 00 40 00 00 00 00 00 00  ; vaddr 0x4000, paddr 0x4000\n" +
  "00d0: 00 00 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; filesz 0x0, memsz 0x2000\n" +
  "00e0: 00 10 00 00 00 00 00 00 51 e5 74 64 06 00 00 00  ; align 0x1000 | PH3: PT_GNU_STACK, RW\n" +
  "00f0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; offset 0, vaddr 0\n" +
  "0100: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; paddr 0, filesz 0\n" +
  "0110: 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00  ; memsz 0, align 0x10\n" +
  "0120: 53 e5 74 64 04 00 00 00 58 01 00 00 00 00 00 00  ; PH4: PT_GNU_PROPERTY, R, offset 0x158\n" +
  "0130: 58 01 00 00 00 00 00 00 58 01 00 00 00 00 00 00  ; vaddr 0x158, paddr 0x158\n" +
  "0140: 20 00 00 00 00 00 00 00 20 00 00 00 00 00 00 00  ; filesz 0x20, memsz 0x20\n" +
  "0150: 08 00 00 00 00 00 00 00 04 00 00 00 10 00 00 00  ; align 8 | note namesz 4, descsz 16\n" +
  "0160: 05 00 00 00 47 4e 55 00 02 00 00 c0 04 00 00 00  ; type 5, GNU\\0, X86_FEATURE_1_AND, len 4\n" +
  "0170: 03 00 00 00 00 00 00 00                          ; IBT | SHSTK, 8-byte pad";

/**
 * The CET-hardened pinned v1 static PIE startup envelope (151 bytes).
 * Matches `PIE_CET_ENVELOPE_HEX` and `PIE_CET_ENVELOPE_SHA256` in `src/verify/elf.ts`.
 */
const ELF64_PIE_CET_ENVELOPE =
  "0000: f3 0f 1e fa          ; endbr64\n" +
  "0004: 31 c0                ; xor eax, eax\n" +
  "0006: 31 ff                ; xor edi, edi\n" +
  "0008: 48 8d 35 f1 1f 00 00 ; lea rsi, [rip+0x1ff1] ; stdin buf at +0x2000 (vaddr 0x4000)\n" +
  "000f: ba 00 10 00 00       ; mov edx, 4096\n" +
  "0014: 0f 05                ; syscall ; read\n" +
  "0016: 48 89 c6             ; mov rsi, rax\n" +
  "0019: 48 85 c0             ; test rax, rax\n" +
  "001c: 79 02                ; jns +2\n" +
  "001e: 31 f6                ; xor esi, esi\n" +
  "0020: 48 8d 3d d9 1f 00 00 ; lea rdi, [rip+0x1fd9] ; stdin buf at vaddr 0x4000\n" +
  "0027: e8 d4 00 00 00       ; call +0xd4 ; leaf_main at +0x100 (vaddr 0x2100)\n" +
  "002c: 48 89 c3             ; mov rbx, rax\n" +
  "002f: 45 31 c0             ; xor r8d, r8d\n" +
  "0032: 48 85 db             ; test rbx, rbx\n" +
  "0035: 79 09                ; jns +9\n" +
  "0037: 48 f7 db             ; neg rbx\n" +
  "003a: 41 b8 01 00 00 00    ; mov r8d, 1\n" +
  "0040: 48 8d 3d b9 37 00 00 ; lea rdi, [rip+0x37b9] ; out end at vaddr 0x5800\n" +
  "0047: c6 07 0a             ; mov byte [rdi], 0x0a\n" +
  "004a: 49 89 fa             ; mov r10, rdi\n" +
  "004d: 41 b9 0a 00 00 00    ; mov r9d, 10\n" +
  "0053: 48 89 d8             ; mov rax, rbx\n" +
  "0056: 31 d2                ; xor edx, edx\n" +
  "0058: 49 f7 f1             ; div r9\n" +
  "005b: 80 c2 30             ; add dl, 0x30\n" +
  "005e: 48 ff cf             ; dec rdi\n" +
  "0061: 88 17                ; mov [rdi], dl\n" +
  "0063: 48 89 c3             ; mov rbx, rax\n" +
  "0066: 48 85 db             ; test rbx, rbx\n" +
  "0069: 75 e8                ; jnz -24\n" +
  "006b: 45 85 c0             ; test r8d, r8d\n" +
  "006e: 74 06                ; jz +6\n" +
  "0070: 48 ff cf             ; dec rdi\n" +
  "0073: c6 07 2d             ; mov byte [rdi], 0x2d\n" +
  "0076: 48 89 fe             ; mov rsi, rdi\n" +
  "0079: 4c 89 d2             ; mov rdx, r10\n" +
  "007c: 48 29 fa             ; sub rdx, rdi\n" +
  "007f: 48 ff c2             ; inc rdx\n" +
  "0082: bf 01 00 00 00       ; mov edi, 1\n" +
  "0087: b8 01 00 00 00       ; mov eax, 1\n" +
  "008c: 0f 05                ; syscall ; write\n" +
  "008e: 31 ff                ; xor edi, edi\n" +
  "0090: b8 e7 00 00 00       ; mov eax, 231\n" +
  "0095: 0f 05                ; syscall ; exit_group";

/**
 * The AArch64 starter leaf returns the input length: `mov x0, x1` then `ret`.
 */
const ELF64_ARM64_LEAF = [
  "0000: e0 03 01 aa      ; mov x0, x1  ; x0 = len",
  "0004: c0 03 5f d6      ; ret",
].join("\n");

/**
 * The first 0x120 bytes of the Linux AArch64 static PIE ELF64 image (`elf64-pie-arm64`),
 * identical in segment layout to `elf64-pie` with `e_machine = 183 (0x00b7, EM_AARCH64)`.
 */
const ELF64_ARM64_HEADER = [
  "0000: 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  ; magic, class 2, LSB, current",
  "0010: 03 00 b7 00 01 00 00 00 00 10 00 00 00 00 00 00  ; ET_DYN, aarch64, entry 0x1000",
  "0020: 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; phoff 0x40, no sections",
  "0030: 00 00 00 00 40 00 38 00 04 00 40 00 00 00 00 00  ; ehsize 64, phentsize 56, phnum 4",
  "0040: 01 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00  ; PH0: PT_LOAD, R, offset 0",
  "0050: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; vaddr 0x0, paddr 0x0",
  "0060: 20 01 00 00 00 00 00 00 20 01 00 00 00 00 00 00  ; filesz 0x120, memsz 0x120",
  "0070: 00 10 00 00 00 00 00 00 01 00 00 00 05 00 00 00  ; align 0x1000 | PH1: PT_LOAD, RX",
  "0080: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; offset 0x1000, vaddr 0x1000",
  "0090: 00 10 00 00 00 00 00 00 00 04 00 00 00 00 00 00  ; paddr 0x1000, filesz 0x400",
  "00a0: 00 04 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x400, align 0x1000",
  "00b0: 01 00 00 00 06 00 00 00 00 20 00 00 00 00 00 00  ; PH2: PT_LOAD, RW, offset 0x2000",
  "00c0: 00 20 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; vaddr 0x2000, paddr 0x2000",
  "00d0: 00 00 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; filesz 0x0, memsz 0x2000",
  "00e0: 00 10 00 00 00 00 00 00 51 e5 74 64 06 00 00 00  ; align 0x1000 | PH3: PT_GNU_STACK, RW",
  "00f0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; offset 0, vaddr 0",
  "0100: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; paddr 0, filesz 0",
  "0110: 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00  ; memsz 0, align 0x10",
].join("\n");

const ELF64_ARM64_NEON_HEADER = ELF64_ARM64_HEADER.replace(
  "0090: 00 10 00 00 00 00 00 00 00 04 00 00 00 00 00 00  ; paddr 0x1000, filesz 0x400",
  "0090: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; paddr 0x1000, filesz 0x1000",
).replace(
  "00a0: 00 04 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x400, align 0x1000",
  "00a0: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x1000, align 0x1000",
);

/**
 * The first 0x178 bytes of the BTI/PAC-hardened Linux AArch64 static PIE ELF64 image
 * (`elf64-pie-bti-arm64`), with 64 KiB guard gaps between PT_LOAD segments and a
 * `PT_GNU_PROPERTY` note declaring `GNU_PROPERTY_AARCH64_FEATURE_1_BTI | PAC`:
 *
 *   PH0  PT_LOAD, R         : file 0x0000..0x0178 at vaddr 0x00000
 *   gap  unmapped           : vaddr 0x10000..0x20000 (64 KiB guard gap)
 *   PH1  PT_LOAD, RX        : file 0x1000..0x1400 at vaddr 0x20000 (e_entry = 0x20000)
 *   gap  unmapped           : vaddr 0x30000..0x40000 (64 KiB guard gap)
 *   PH2  PT_LOAD, RW        : file 0x2000 (filesz 0, memsz 0x2000) at vaddr 0x40000
 *   PH3  PT_GNU_STACK, RW   : non-executable stack
 *   PH4  PT_GNU_PROPERTY, R : file 0x0158..0x0178 at vaddr 0x00158 (BTI | PAC)
 */
const ELF64_ARM64_BTI_HEADER = [
  "0000: 7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00  ; magic, class 2, LSB, current",
  "0010: 03 00 b7 00 01 00 00 00 00 00 02 00 00 00 00 00  ; ET_DYN, aarch64, entry 0x20000",
  "0020: 40 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; phoff 0x40, no sections",
  "0030: 00 00 00 00 40 00 38 00 05 00 40 00 00 00 00 00  ; ehsize 64, phentsize 56, phnum 5",
  "0040: 01 00 00 00 04 00 00 00 00 00 00 00 00 00 00 00  ; PH0: PT_LOAD, R, offset 0",
  "0050: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; vaddr 0x0, paddr 0x0",
  "0060: 78 01 00 00 00 00 00 00 78 01 00 00 00 00 00 00  ; filesz 0x178, memsz 0x178",
  "0070: 00 10 00 00 00 00 00 00 01 00 00 00 05 00 00 00  ; align 0x1000 | PH1: PT_LOAD, RX",
  "0080: 00 10 00 00 00 00 00 00 00 00 02 00 00 00 00 00  ; offset 0x1000, vaddr 0x20000",
  "0090: 00 00 02 00 00 00 00 00 00 04 00 00 00 00 00 00  ; paddr 0x20000, filesz 0x400",
  "00a0: 00 04 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x400, align 0x1000",
  "00b0: 01 00 00 00 06 00 00 00 00 20 00 00 00 00 00 00  ; PH2: PT_LOAD, RW, offset 0x2000",
  "00c0: 00 00 04 00 00 00 00 00 00 00 04 00 00 00 00 00  ; vaddr 0x40000, paddr 0x40000",
  "00d0: 00 00 00 00 00 00 00 00 00 20 00 00 00 00 00 00  ; filesz 0x0, memsz 0x2000",
  "00e0: 00 10 00 00 00 00 00 00 51 e5 74 64 06 00 00 00  ; align 0x1000 | PH3: PT_GNU_STACK, RW",
  "00f0: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; offset 0, vaddr 0",
  "0100: 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00  ; paddr 0, filesz 0",
  "0110: 00 00 00 00 00 00 00 00 10 00 00 00 00 00 00 00  ; memsz 0, align 0x10",
  "0120: 53 e5 74 64 04 00 00 00 58 01 00 00 00 00 00 00  ; PH4: PT_GNU_PROPERTY, R, offset 0x158",
  "0130: 58 01 00 00 00 00 00 00 58 01 00 00 00 00 00 00  ; vaddr 0x158, paddr 0x158",
  "0140: 20 00 00 00 00 00 00 00 20 00 00 00 00 00 00 00  ; filesz 0x20, memsz 0x20",
  "0150: 08 00 00 00 00 00 00 00 04 00 00 00 10 00 00 00  ; align 8 | note namesz 4, descsz 16",
  "0160: 05 00 00 00 47 4e 55 00 00 00 00 c0 04 00 00 00  ; type 5, GNU\\0, AARCH64_FEATURE_1_AND, len 4",
  "0170: 03 00 00 00 00 00 00 00                          ; BTI | PAC, 4-byte pad",
].join("\n");

const ELF64_ARM64_NEON_BTI_HEADER = ELF64_ARM64_BTI_HEADER.replace(
  "0090: 00 00 02 00 00 00 00 00 00 04 00 00 00 00 00 00  ; paddr 0x20000, filesz 0x400",
  "0090: 00 00 02 00 00 00 00 00 00 10 00 00 00 00 00 00  ; paddr 0x20000, filesz 0x1000",
).replace(
  "00a0: 00 04 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x400, align 0x1000",
  "00a0: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; memsz 0x1000, align 0x1000",
);

const ELF64_ARM64_BTI_LEAF = [
  "0000: 5f 24 03 d5      ; bti c",
  "0004: e0 03 01 aa      ; mov x0, x1  ; x0 = len",
  "0008: c0 03 5f d6      ; ret",
].join("\n");

/**
 * The pinned BTI/PAC-hardened v1 Linux AArch64 static PIE startup envelope (164 bytes at vaddr
 * `0x20000`), authored instruction by instruction. Matches `ARM64_PIE_BTI_ENVELOPE_HEX` and
 * `ARM64_PIE_BTI_ENVELOPE_SHA256` in `src/verify/elf.ts`.
 */
const ELF64_ARM64_PIE_BTI_ENVELOPE = [
  "0000: 5f 24 03 d5 ; bti c",
  "0004: 00 00 80 d2 ; movz x0, #0",
  "0008: c1 ff 0f 10 ; adr x1, +0x1fff8 ; stdin buf at vaddr 0x40000",
  "000c: 02 00 82 d2 ; movz x2, #4096",
  "0010: e8 07 80 d2 ; movz x8, #63 ; __NR_read",
  "0014: 01 00 00 d4 ; svc #0",
  "0018: e1 03 00 aa ; mov x1, x0",
  "001c: 1f 00 00 f1 ; cmp x0, #0",
  "0020: 4a 00 00 54 ; b.ge +8",
  "0024: 01 00 80 d2 ; movz x1, #0",
  "0028: c0 fe 0f 10 ; adr x0, +0x1ffd8 ; stdin buf at vaddr 0x40000",
  "002c: 35 00 00 94 ; bl +0xd4 ; leaf_main at vaddr 0x20100",
  "0030: f3 03 00 aa ; mov x19, x0",
  "0034: 14 00 80 d2 ; movz x20, #0",
  "0038: 7f 02 00 f1 ; cmp x19, #0",
  "003c: 6a 00 00 54 ; b.ge +12",
  "0040: f3 03 13 cb ; neg x19, x19",
  "0044: 34 00 80 d2 ; movz x20, #1",
  "0048: d5 bd 10 10 ; adr x21, +0x217b8 ; out end at vaddr 0x41800",
  "004c: 49 01 80 52 ; movz w9, #0x0a",
  "0050: a9 02 00 39 ; strb w9, [x21]",
  "0054: f6 03 15 aa ; mov x22, x21",
  "0058: 4a 01 80 d2 ; movz x10, #10",
  "005c: 6b 0a ca 9a ; udiv x11, x19, x10",
  "0060: 6c cd 0a 9b ; msub x12, x11, x10, x19",
  "0064: 8c c1 00 11 ; add w12, w12, #0x30",
  "0068: ac fe 1f 38 ; strb w12, [x21, #-1]!",
  "006c: f3 03 0b aa ; mov x19, x11",
  "0070: 73 ff ff b5 ; cbnz x19, -20",
  "0074: 74 00 00 b4 ; cbz x20, +12",
  "0078: a9 05 80 52 ; movz w9, #0x2d",
  "007c: a9 fe 1f 38 ; strb w9, [x21, #-1]!",
  "0080: 20 00 80 d2 ; movz x0, #1",
  "0084: e1 03 15 aa ; mov x1, x21",
  "0088: c2 02 15 cb ; sub x2, x22, x21",
  "008c: 42 04 00 91 ; add x2, x2, #1",
  "0090: 08 08 80 d2 ; movz x8, #64 ; __NR_write",
  "0094: 01 00 00 d4 ; svc #0",
  "0098: 00 00 80 d2 ; movz x0, #0",
  "009c: c8 0b 80 d2 ; movz x8, #94 ; __NR_exit_group",
  "00a0: 01 00 00 d4 ; svc #0",
].join("\n");

/**
 * The pinned v1 Linux AArch64 static PIE startup envelope (160 bytes), authored instruction
 * by instruction. Matches `ARM64_PIE_ENVELOPE_HEX` and `ARM64_PIE_ENVELOPE_SHA256` in
 * `src/verify/elf.ts`.
 */
const ELF64_ARM64_PIE_ENVELOPE = [
  "0000: 00 00 80 d2 ; movz x0, #0",
  "0004: e1 7f 00 10 ; adr x1, +0xffc ; stdin buf at +0x1000",
  "0008: 02 00 82 d2 ; movz x2, #4096",
  "000c: e8 07 80 d2 ; movz x8, #63 ; __NR_read",
  "0010: 01 00 00 d4 ; svc #0",
  "0014: e1 03 00 aa ; mov x1, x0",
  "0018: 1f 00 00 f1 ; cmp x0, #0",
  "001c: 4a 00 00 54 ; b.ge +8",
  "0020: 01 00 80 d2 ; movz x1, #0",
  "0024: e0 7e 00 10 ; adr x0, +0xfdc ; stdin buf at +0x1000",
  "0028: 36 00 00 94 ; bl +0xd8 ; leaf_main at +0x100",
  "002c: f3 03 00 aa ; mov x19, x0",
  "0030: 14 00 80 d2 ; movz x20, #0",
  "0034: 7f 02 00 f1 ; cmp x19, #0",
  "0038: 6a 00 00 54 ; b.ge +12",
  "003c: f3 03 13 cb ; neg x19, x19",
  "0040: 34 00 80 d2 ; movz x20, #1",
  "0044: f5 3d 01 10 ; adr x21, +0x27bc ; out end at +0x2800",
  "0048: 49 01 80 52 ; movz w9, #0x0a",
  "004c: a9 02 00 39 ; strb w9, [x21]",
  "0050: f6 03 15 aa ; mov x22, x21",
  "0054: 4a 01 80 d2 ; movz x10, #10",
  "0058: 6b 0a ca 9a ; udiv x11, x19, x10",
  "005c: 6c cd 0a 9b ; msub x12, x11, x10, x19",
  "0060: 8c c1 00 11 ; add w12, w12, #0x30",
  "0064: ac fe 1f 38 ; strb w12, [x21, #-1]!",
  "0068: f3 03 0b aa ; mov x19, x11",
  "006c: 73 ff ff b5 ; cbnz x19, -20",
  "0070: 74 00 00 b4 ; cbz x20, +12",
  "0074: a9 05 80 52 ; movz w9, #0x2d",
  "0078: a9 fe 1f 38 ; strb w9, [x21, #-1]!",
  "007c: 20 00 80 d2 ; movz x0, #1",
  "0080: e1 03 15 aa ; mov x1, x21",
  "0084: c2 02 15 cb ; sub x2, x22, x21",
  "0088: 42 04 00 91 ; add x2, x2, #1",
  "008c: 08 08 80 d2 ; movz x8, #64 ; __NR_write",
  "0090: 01 00 00 d4 ; svc #0",
  "0094: 00 00 80 d2 ; movz x0, #0",
  "0098: c8 0b 80 d2 ; movz x8, #94 ; __NR_exit_group",
  "009c: 01 00 00 d4 ; svc #0",
].join("\n");

import {
  ARM64_PIE_BTI_GATED_ENVELOPE_HEX,
  ARM64_PIE_GATED_ENVELOPE_HEX,
  PIE_GATED_CET_ENVELOPE_HEX,
  PIE_GATED_ENVELOPE_HEX,
} from "../verify/elf.ts";

function formatHexLines(hex: string): string {
  const lines: string[] = [];
  for (let i = 0; i < hex.length; i += 32) {
    const off = (i / 2).toString(16).padStart(4, "0");
    const chunk = hex.slice(i, i + 32);
    const pairs: string[] = [];
    for (let j = 0; j < chunk.length; j += 2) pairs.push(chunk.slice(j, j + 2));
    lines.push(`${off}: ${pairs.join(" ")}`);
  }
  return lines.join("\n");
}

const ELF64_GATED_HEADER = ELF64_AVX2_HEADER.replace(
  "0060: 78 01 00 00 00 00 00 00 78 01 00 00 00 00 00 00  ; filesz 0x178, memsz 0x178",
  "0060: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; filesz 0x1000, memsz 0x1000 (includes 0x0f00 feature table)",
);

const ELF64_GATED_CET_HEADER = ELF64_AVX2_CET_HEADER.replace(
  "0060: 88 01 00 00 00 00 00 00 88 01 00 00 00 00 00 00  ; filesz 0x188, memsz 0x188",
  "0060: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; filesz 0x1000, memsz 0x1000 (includes 0x0f00 feature table)",
);

const ELF64_ARM64_GATED_HEADER = ELF64_ARM64_NEON_HEADER.replace(
  "0060: 20 01 00 00 00 00 00 00 20 01 00 00 00 00 00 00  ; filesz 0x120, memsz 0x120",
  "0060: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; filesz 0x1000, memsz 0x1000 (includes 0x0f00 feature table)",
);

const ELF64_ARM64_BTI_GATED_HEADER = ELF64_ARM64_NEON_BTI_HEADER.replace(
  "0060: 78 01 00 00 00 00 00 00 78 01 00 00 00 00 00 00  ; filesz 0x178, memsz 0x178",
  "0060: 00 10 00 00 00 00 00 00 00 10 00 00 00 00 00 00  ; filesz 0x1000, memsz 0x1000 (includes 0x0f00 feature table)",
);

const ELF64_GATED_CET_LEAF = [
  "0000: f3 0f 1e fa          ; endbr64",
  "0004: 48 89 f0             ; mov rax, rsi",
  "0007: c3                   ; ret",
].join("\n");

const ELF64_PIE_GATED_ENVELOPE = formatHexLines(PIE_GATED_ENVELOPE_HEX);
const ELF64_PIE_GATED_CET_ENVELOPE = formatHexLines(PIE_GATED_CET_ENVELOPE_HEX);
const ELF64_ARM64_PIE_GATED_ENVELOPE = formatHexLines(ARM64_PIE_GATED_ENVELOPE_HEX);
const ELF64_ARM64_PIE_BTI_GATED_ENVELOPE = formatHexLines(ARM64_PIE_BTI_GATED_ENVELOPE_HEX);

export const TEMPLATES: readonly Template[] = [
  {
    name: "elf64-pie",
    target: X86_64_ARCH.id,
    summary: "a static PIE ELF64 image with the pinned startup envelope at 0x1000 and leaf_main at 0x1100",
    abi: "zerolang-leaf-v1",
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 128,
    header_hex: ELF64_HEADER,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_PIE_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_LEAF,
    starter: "returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-simd",
    target: X86_64_ARCH.id,
    summary: "a static PIE ELF64 image under zerolang-simd-v1 with a 3840-byte leaf_main slot at 0x1100",
    abi: "zerolang-simd-v1",
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 3840,
    header_hex: ELF64_SIMD_HEADER,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_PIE_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_LEAF,
    starter: "returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-avx2",
    target: X86_64_ARCH.id,
    summary: "a static PIE ELF64 image under zerolang-avx2-v1 with x86-64-v3 GNU_PROPERTY note, pinned CPUID/XGETBV gate, and a 3840-byte leaf_main slot at 0x1100",
    abi: "zerolang-avx2-v1",
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 3840,
    header_hex: ELF64_AVX2_HEADER,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_PIE_AVX2_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_AVX2_LEAF,
    starter: "clears upper YMM state and returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-avx2-cet",
    target: X86_64_ARCH.id,
    summary: "a CET-hardened static PIE ELF64 image under zerolang-avx2-v1 with IBT+SHSTK and x86-64-v3 notes, pinned CPUID/XGETBV gate, and 4 KiB guard gaps",
    abi: "zerolang-avx2-v1",
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 3840,
    header_hex: ELF64_AVX2_CET_HEADER,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_PIE_AVX2_CET_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_AVX2_CET_LEAF,
    starter: "clears upper YMM state and returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-avx512",
    target: X86_64_ARCH.id,
    summary: "a static PIE ELF64 image under zerolang-avx512-v1 with x86-64-v4 GNU_PROPERTY note, pinned CPUID/XGETBV(0xe6) gate, and a 3840-byte leaf_main slot at 0x1100",
    abi: "zerolang-avx512-v1",
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 3840,
    header_hex: ELF64_AVX512_HEADER,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_PIE_AVX512_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_AVX512_LEAF,
    starter: "zeroes zmm0, clears upper vector state, and returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-avx512-cet",
    target: X86_64_ARCH.id,
    summary: "a CET-hardened static PIE ELF64 image under zerolang-avx512-v1 with IBT+SHSTK and x86-64-v4 notes, pinned CPUID/XGETBV(0xe6) gate, and 4 KiB guard gaps",
    abi: "zerolang-avx512-v1",
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 3840,
    header_hex: ELF64_AVX512_CET_HEADER,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_PIE_AVX512_CET_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_AVX512_CET_LEAF,
    starter: "zeroes zmm0, clears upper vector state, and returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-cet",
    target: X86_64_ARCH.id,
    summary: "a CET-hardened static PIE ELF64 image with PT_GNU_PROPERTY (IBT+SHSTK), endbr64 entry, and 4 KiB segment guard gaps",
    abi: "zerolang-leaf-v1",
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 128,
    header_hex: ELF64_CET_HEADER,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_PIE_CET_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_LEAF,
    starter: "returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-arm64",
    target: AARCH64_ARCH.id,
    summary: "a Linux AArch64 static PIE ELF64 image with the pinned startup envelope at 0x1000 and leaf_main at 0x1100",
    abi: "zerolang-leaf-arm64-v1",
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 128,
    header_hex: ELF64_ARM64_HEADER,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_ARM64_PIE_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_ARM64_LEAF,
    starter: "returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-neon-arm64",
    target: AARCH64_ARCH.id,
    summary: "a Linux AArch64 static PIE ELF64 image with 3,840 bytes for NEON leaf_main (zerolang-neon-arm64-v1)",
    abi: "zerolang-neon-arm64-v1",
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 3840,
    header_hex: ELF64_ARM64_NEON_HEADER,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_ARM64_PIE_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_ARM64_LEAF,
    starter: "returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-bti-arm64",
    target: AARCH64_ARCH.id,
    summary: "a BTI/PAC-hardened Linux AArch64 static PIE ELF64 image with PT_GNU_PROPERTY (BTI+PAC), bti c entry, and 64 KiB segment guard gaps",
    abi: "zerolang-leaf-arm64-v1",
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 128,
    header_hex: ELF64_ARM64_BTI_HEADER,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_ARM64_PIE_BTI_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_ARM64_BTI_LEAF,
    starter: "lands on bti c and returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-neon-bti-arm64",
    target: AARCH64_ARCH.id,
    summary: "a BTI/PAC-hardened Linux AArch64 static PIE ELF64 image under zerolang-neon-arm64-v1 with PT_GNU_PROPERTY (BTI+PAC), bti c entry, 64 KiB guard gaps, and 3,840 bytes for leaf_main",
    abi: "zerolang-neon-arm64-v1",
    range_id: "leaf_main",
    file_offset: 0x1100,
    capacity: 3840,
    header_hex: ELF64_ARM64_NEON_BTI_HEADER,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_ARM64_PIE_BTI_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_ARM64_BTI_LEAF,
    starter: "lands on bti c and returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-gated",
    target: X86_64_ARCH.id,
    summary: "a table-driven CPUID/XGETBV-gated static PIE ELF64 image reading pinned required_features_mask from .rodata at 0x0f00 with leaf_main at 0x1300",
    abi: "zerolang-simd-v1",
    range_id: "leaf_main",
    file_offset: 0x1300,
    capacity: 3328,
    header_hex: ELF64_GATED_HEADER,
    header_pad_bytes: 0x1000,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_PIE_GATED_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_LEAF,
    starter: "returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-gated-cet",
    target: X86_64_ARCH.id,
    summary: "a CET-hardened table-driven CPUID/XGETBV-gated static PIE ELF64 image reading required_features_mask from .rodata at 0x0f00 with leaf_main at 0x1300",
    abi: "zerolang-simd-v1",
    range_id: "leaf_main",
    file_offset: 0x1300,
    capacity: 3328,
    header_hex: ELF64_GATED_CET_HEADER,
    header_pad_bytes: 0x1000,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_PIE_GATED_CET_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_GATED_CET_LEAF,
    starter: "returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-gated-arm64",
    target: AARCH64_ARCH.id,
    summary: "a table-driven AT_HWCAP/SVE-VL-gated Linux AArch64 static PIE ELF64 image reading pinned feature/VL masks from .rodata at 0x0f00 with leaf_main at 0x1200",
    abi: "zerolang-neon-arm64-v1",
    range_id: "leaf_main",
    file_offset: 0x1200,
    capacity: 3584,
    header_hex: ELF64_ARM64_GATED_HEADER,
    header_pad_bytes: 0x1000,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_ARM64_PIE_GATED_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_ARM64_LEAF,
    starter: "returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
  },
  {
    name: "elf64-pie-bti-gated-arm64",
    target: AARCH64_ARCH.id,
    summary: "a BTI/PAC-hardened table-driven AT_HWCAP/SVE-VL-gated Linux AArch64 static PIE ELF64 image reading pinned feature/VL masks from .rodata at 0x0f00 with leaf_main at 0x1200",
    abi: "zerolang-neon-arm64-v1",
    range_id: "leaf_main",
    file_offset: 0x1200,
    capacity: 3584,
    header_hex: ELF64_ARM64_BTI_GATED_HEADER,
    header_pad_bytes: 0x1000,
    envelope_offset: 0x1000,
    envelope_hex: ELF64_ARM64_PIE_BTI_GATED_ENVELOPE,
    image_size: 0x2000,
    leaf_hex: ELF64_ARM64_BTI_LEAF,
    starter: "returns the input length",
    intent: ELF64_INTENT,
    tests: ELF64_TESTS,
    fuzz: ELF64_FUZZ,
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
  const bytes = parsed.bytes;
  if (template.header_pad_bytes !== undefined && bytes.length < template.header_pad_bytes) {
    const padded = bytes.slice();
    while (padded.length < template.header_pad_bytes) padded.push(0);
    return padded;
  }
  return bytes;
}

/** The pinned startup envelope bytes a template copies, or null when absent or invalid hex. */
export function templateEnvelope(template: Template): number[] | null {
  if (template.envelope_hex === null) {
    return null;
  }
  const parsed = parseHexInput(template.envelope_hex);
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
