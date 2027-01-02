/**
 * Starting WebAssembly (`wasm32`) module templates with fixed-size function slots.
 *
 * Every byte of a template container and starter body is authored verbatim here as hex,
 * matching the no-generated-code rule in `AGENTS.md` and `src/templates/templates.ts`.
 * Nothing in this module assembles, compiles, synthesizes, or relocates instructions.
 *
 * Every section byte length and function `body_size` uses an exact 5-byte padded unsigned
 * 32-bit LEB128 header (`WASM_PADDED_U32_LEB_BYTES = 5`). Unused slack bytes inside each
 * fixed-size function slot hold `0x00` (`unreachable`), and the final byte of each slot
 * holds `0x0b` (`end`). Editing the function body in place never shifts any section or
 * function offset in the `.wasm` image.
 */
import { parseHexInput } from "../verify/parse-hex.ts";
import { decodePaddedU32Leb, validateWasmSlotHeader } from "./slot.ts";
import {
  WASM_END_BYTE,
  WASM_MAGIC,
  WASM_PADDED_U32_LEB_BYTES,
  WASM_TRAP_BYTE,
  WASM_VERSION,
  type WasmProfileId,
  type WasmSlotSpec,
  type WasmTargetId,
} from "./types.ts";

/** Fixed slot capacities encoded verbatim in the hand-authored template header bytes below. */
const WASM_TEMPLATE_LEAF_SLOT_BYTES = 256;
const WASM_TEMPLATE_MODULE_SLOT_BYTES = 8192;

export type WasmTemplate = {
  /** The name `--template` accepts. */
  name: string;
  /** The wasm32 target this template belongs to. */
  target: WasmTargetId;
  /** The wasm32 profile/ABI governing this template's slot, memory, and imports. */
  abi: WasmProfileId;
  /** One-line description of the container and slot layout. */
  summary: string;
  /** The editable range identifier in `project.json`. */
  range_id: string;
  /** Byte offset of the 5-byte padded u32 LEB128 `body_size` header. */
  size_offset: number;
  /** Byte offset of the fixed-size function slot body (`size_offset + 5`). */
  file_offset: number;
  /** Fixed byte capacity of the function slot (including closing `0x0b`). */
  capacity: number;
  /** Authored `.wasm` container bytes from offset 0 up to `file_offset`. */
  header_hex: string;
  /** Authored starter function bytes (`vec(locals)` + instructions ending in `return`). */
  leaf_hex: string;
  /** One-line summary of the starter function's behavior. */
  starter: string;
  /** Starter `intent.md` content. */
  intent: string;
  /** Starter `tests/public.json` content. */
  tests: string;
};

export type WasmTemplateImageResult =
  | { ok: true; bytes: number[]; usedLength: number; slot: WasmSlotSpec }
  | { ok: false; code: string; message: string };

const EMPTY_TESTS = [
  "{",
  '  "cases": []',
  "}",
  "",
].join("\n");

const WASM_CORE_INTENT = [
  "# Intent",
  "",
  "This wasm32-core module exports `memory` (bounded 1 page, 64 KiB) and `leaf_main(ptr: i32, len: i32) -> i32`.",
  "It imports nothing and operates only on its arguments and bounded linear memory.",
  "",
  "## Behavior",
  "",
  "Replace this paragraph with the exact return value for each input.",
  "",
].join("\n");

const WASM_CORE_SIMD_INTENT = [
  "# Intent",
  "",
  "This wasm32-core SIMD module exports `memory` (bounded 1..16 pages, 1 MiB max) and `simd_main(ptr: i32, len: i32) -> i32`.",
  "It imports nothing and permits Fixed-Width 128-bit WebAssembly SIMD (`v128`, `0xfd`).",
  "",
  "## Behavior",
  "",
  "Replace this paragraph with the exact return value and memory effect for each input.",
  "",
].join("\n");

const WASM_WASI_INTENT = [
  "# Intent",
  "",
  "This wasm32-wasi module imports `fd_write` and `proc_exit` from `wasi_snapshot_preview1`,",
  "declares bounded linear memory (1..256 pages, 16 MiB max), and exports `memory` and `_start() -> ()`.",
  "",
  "## Behavior",
  "",
  "Replace this paragraph with the CLI output, `/fixture` reads, and exit status for each input.",
  "",
].join("\n");

const WASM_BROWSER_INTENT = [
  "# Intent",
  "",
  "This wasm32-browser module imports nothing (no WASI or host imports),",
  "declares bounded linear memory (1..256 pages, 16 MiB max), and exports `memory` and `run(ptr: i32, len: i32) -> i32`.",
  "",
  "## Behavior",
  "",
  "Replace this paragraph with the exact return value and linear memory output for each input.",
  "",
].join("\n");

const WASM64_CORE_INTENT = [
  "# Intent",
  "",
  "This wasm64-core module exports `memory` (Memory64 bounded 1 page, 64 KiB) and `leaf_main(ptr: i64, len: i64) -> i64`.",
  "It imports nothing and operates only on its arguments and bounded 64-bit linear memory.",
  "",
  "## Behavior",
  "",
  "Replace this paragraph with the exact return value for each input.",
  "",
].join("\n");

const WASM64_CORE_SIMD_INTENT = [
  "# Intent",
  "",
  "This wasm64-core SIMD module exports `memory` (Memory64 bounded 1..16 pages, 1 MiB max) and `simd_main(ptr: i64, len: i64) -> i64`.",
  "It imports nothing and permits Fixed-Width 128-bit WebAssembly SIMD (`v128`, `0xfd`).",
  "",
  "## Behavior",
  "",
  "Replace this paragraph with the exact return value and memory effect for each input.",
  "",
].join("\n");

const WASM64_WASI_INTENT = [
  "# Intent",
  "",
  "This wasm64-wasi module imports `fd_write` and `proc_exit` from `wasi_snapshot_preview1`,",
  "declares bounded Memory64 linear memory (1..65,536 pages, 4 GiB portable max), and exports `memory` and `_start() -> ()`.",
  "",
  "## Behavior",
  "",
  "Replace this paragraph with the CLI output, `/fixture` reads, and exit status for each input.",
  "",
].join("\n");

const WASM64_BROWSER_INTENT = [
  "# Intent",
  "",
  "This wasm64-browser module imports nothing (no WASI or host imports),",
  "declares bounded Memory64 linear memory (1..65,536 pages, 4 GiB portable max), and exports `memory` and `run(ptr: i64, len: i64) -> i64`.",
  "",
  "## Behavior",
  "",
  "Replace this paragraph with the exact return value and linear memory output for each input.",
  "",
].join("\n");

/**
 * Starter function for `(ptr: i32, len: i32) -> i32` slots: 0 locals, `local.get 1`, `return`.
 * Returns `len`, leaving slack bytes `4 .. capacity - 2` in polymorphic `0x00` (`unreachable`)
 * state before the closing `0x0b` (`end`) at `capacity - 1`.
 */
const STARTER_RETURN_LEN_HEX = [
  "0000: 00               ; 0 local declarations",
  "0001: 20 01            ; local.get 1  ; len",
  "0003: 0f               ; return",
].join("\n");

/**
 * Starter function for `wasm32-wasi` `_start() -> ()`: 0 locals, `return`.
 */
const STARTER_WASI_RETURN_HEX = [
  "0000: 00               ; 0 local declarations",
  "0001: 0f               ; return",
].join("\n");

/**
 * `wasm32-core` (leaf profile, 256-byte fixed slot) container bytes, authored field by field:
 *   0x0000..0x0007 : magic `\0asm` + version 1
 *   0x0008..0x0014 : Type section (padded size 7): 1 type `(i32, i32) -> (i32)`
 *   0x0015..0x001c : Function section (padded size 2): 1 func -> type 0
 *   0x001d..0x0026 : Memory section (padded size 4): 1 memory, explicit max 1..1 pages
 *   0x0027..0x0042 : Export section (padded size 22): `"memory"` -> mem 0, `"leaf_main"` -> func 0
 *   0x0043..0x0049 : Code section header (padded size 262 = 1 + 5 + 256), count = 1
 *   0x004a..0x004e : Func 0 padded 5-byte LEB128 `body_size = 256` (`80 82 80 80 00`)
 *   0x004f..0x014e : Func 0 fixed 256-byte slot (`file_offset = 79`, `capacity = 256`)
 */
const WASM32_CORE_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 87 80 80 80 00                            ; type section, padded size 7",
  "000e: 01 60 02 7f 7f 01 7f                         ; 1 type: (i32, i32) -> (i32)",
  "0015: 03 82 80 80 80 00                            ; function section, padded size 2",
  "001b: 01 00                                        ; 1 func: type 0",
  "001d: 05 84 80 80 80 00                            ; memory section, padded size 4",
  "0023: 01 01 01 01                                  ; 1 memory: min 1, max 1 page (64 KiB)",
  "0027: 07 96 80 80 80 00                            ; export section, padded size 22",
  "002d: 02                                           ; 2 exports",
  "002e: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "0037: 09 6c 65 61 66 5f 6d 61 69 6e 00 00          ; \"leaf_main\" -> func 0",
  "0043: 0a 86 82 80 80 00 01                         ; code section, padded size 262, 1 body",
  "004a: 80 82 80 80 00                               ; func 0 body_size = 256 (padded u32 LEB128)",
].join("\n");

/**
 * `wasm32-core-simd` (SIMD profile, 8,192-byte fixed slot) container bytes:
 *   0x0000..0x0007 : magic `\0asm` + version 1
 *   0x0008..0x0014 : Type section (padded size 7): 1 type `(i32, i32) -> (i32)`
 *   0x0015..0x001c : Function section (padded size 2): 1 func -> type 0
 *   0x001d..0x0026 : Memory section (padded size 4): 1 memory, explicit max 1..16 pages (1 MiB)
 *   0x0027..0x0042 : Export section (padded size 22): `"memory"` -> mem 0, `"simd_main"` -> func 0
 *   0x0043..0x0049 : Code section header (padded size 8198 = 1 + 5 + 8192), count = 1
 *   0x004a..0x004e : Func 0 padded 5-byte LEB128 `body_size = 8192` (`80 c0 80 80 00`)
 *   0x004f..0x204e : Func 0 fixed 8192-byte slot (`file_offset = 79`, `capacity = 8192`)
 */
const WASM32_CORE_SIMD_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 87 80 80 80 00                            ; type section, padded size 7",
  "000e: 01 60 02 7f 7f 01 7f                         ; 1 type: (i32, i32) -> (i32)",
  "0015: 03 82 80 80 80 00                            ; function section, padded size 2",
  "001b: 01 00                                        ; 1 func: type 0",
  "001d: 05 84 80 80 80 00                            ; memory section, padded size 4",
  "0023: 01 01 01 10                                  ; 1 memory: min 1, max 16 pages (1 MiB)",
  "0027: 07 96 80 80 80 00                            ; export section, padded size 22",
  "002d: 02                                           ; 2 exports",
  "002e: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "0037: 09 73 69 6d 64 5f 6d 61 69 6e 00 00          ; \"simd_main\" -> func 0",
  "0043: 0a 86 c0 80 80 00 01                         ; code section, padded size 8198, 1 body",
  "004a: 80 c0 80 80 00                               ; func 0 body_size = 8192 (padded u32 LEB128)",
].join("\n");

/**
 * `wasm32-wasi` (WASI preview1 profile, 8,192-byte fixed slot) container bytes:
 *   0x0000..0x0007 : magic `\0asm` + version 1
 *   0x0008..0x001d : Type section (padded size 16):
 *                    type 0 `(i32, i32, i32, i32) -> (i32)` (`fd_write`),
 *                    type 1 `(i32) -> ()` (`proc_exit`),
 *                    type 2 `() -> ()` (`_start`)
 *   0x001e..0x0069 : Import section (padded size 70):
 *                    func 0 `wasi_snapshot_preview1.fd_write` (type 0),
 *                    func 1 `wasi_snapshot_preview1.proc_exit` (type 1)
 *   0x006a..0x0071 : Function section (padded size 2): 1 defined func (func 2) -> type 2
 *   0x0072..0x007c : Memory section (padded size 5): 1 memory, explicit max 1..256 pages (16 MiB)
 *   0x007d..0x0095 : Export section (padded size 19): `"memory"` -> mem 0, `"_start"` -> func 2
 *   0x0096..0x009c : Code section header (padded size 8198 = 1 + 5 + 8192), count = 1
 *   0x009d..0x00a1 : Func 2 padded 5-byte LEB128 `body_size = 8192` (`80 c0 80 80 00`)
 *   0x00a2..0x20a1 : Func 2 fixed 8192-byte slot (`file_offset = 162`, `capacity = 8192`)
 */
const WASM32_WASI_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 90 80 80 80 00                            ; type section, padded size 16",
  "000e: 03                                           ; 3 types",
  "000f: 60 04 7f 7f 7f 7f 01 7f                      ; type 0: (i32, i32, i32, i32) -> (i32)",
  "0017: 60 01 7f 00                                  ; type 1: (i32) -> ()",
  "001b: 60 00 00                                     ; type 2: () -> ()",
  "001e: 02 c6 80 80 80 00                            ; import section, padded size 70",
  "0024: 02                                           ; 2 imports",
  "0025: 16 77 61 73 69 5f 73 6e 61 70 73 68 6f 74 5f 70 72 65 76 69 65 77 31 ; \"wasi_snapshot_preview1\"",
  "003c: 08 66 64 5f 77 72 69 74 65 00 00             ; \"fd_write\" -> func type 0",
  "0047: 16 77 61 73 69 5f 73 6e 61 70 73 68 6f 74 5f 70 72 65 76 69 65 77 31 ; \"wasi_snapshot_preview1\"",
  "005e: 09 70 72 6f 63 5f 65 78 69 74 00 01          ; \"proc_exit\" -> func type 1",
  "006a: 03 82 80 80 80 00                            ; function section, padded size 2",
  "0070: 01 02                                        ; 1 defined func (func 2): type 2",
  "0072: 05 85 80 80 80 00                            ; memory section, padded size 5",
  "0078: 01 01 01 80 02                               ; 1 memory: min 1, max 256 pages (16 MiB)",
  "007d: 07 93 80 80 80 00                            ; export section, padded size 19",
  "0083: 02                                           ; 2 exports",
  "0084: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "008d: 06 5f 73 74 61 72 74 00 02                   ; \"_start\" -> func 2",
  "0096: 0a 86 c0 80 80 00 01                         ; code section, padded size 8198, 1 body",
  "009d: 80 c0 80 80 00                               ; func 2 body_size = 8192 (padded u32 LEB128)",
].join("\n");

/**
 * `wasm32-browser` (browser profile, 8,192-byte fixed slot, zero imports) container bytes:
 *   0x0000..0x0007 : magic `\0asm` + version 1
 *   0x0008..0x0014 : Type section (padded size 7): 1 type `(i32, i32) -> (i32)`
 *   0x0015..0x001c : Function section (padded size 2): 1 func -> type 0
 *   0x001d..0x0027 : Memory section (padded size 5): 1 memory, explicit max 1..256 pages (16 MiB)
 *   0x0028..0x003d : Export section (padded size 16): `"memory"` -> mem 0, `"run"` -> func 0
 *   0x003e..0x0044 : Code section header (padded size 8198 = 1 + 5 + 8192), count = 1
 *   0x0045..0x0049 : Func 0 padded 5-byte LEB128 `body_size = 8192` (`80 c0 80 80 00`)
 *   0x004a..0x2049 : Func 0 fixed 8192-byte slot (`file_offset = 74`, `capacity = 8192`)
 */
const WASM32_BROWSER_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 87 80 80 80 00                            ; type section, padded size 7",
  "000e: 01 60 02 7f 7f 01 7f                         ; 1 type: (i32, i32) -> (i32)",
  "0015: 03 82 80 80 80 00                            ; function section, padded size 2",
  "001b: 01 00                                        ; 1 func: type 0",
  "001d: 05 85 80 80 80 00                            ; memory section, padded size 5",
  "0023: 01 01 01 80 02                               ; 1 memory: min 1, max 256 pages (16 MiB)",
  "0028: 07 90 80 80 80 00                            ; export section, padded size 16",
  "002e: 02                                           ; 2 exports",
  "002f: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "0038: 03 72 75 6e 00 00                            ; \"run\" -> func 0",
  "003e: 0a 86 c0 80 80 00 01                         ; code section, padded size 8198, 1 body",
  "0045: 80 c0 80 80 00                               ; func 0 body_size = 8192 (padded u32 LEB128)",
].join("\n");

/**
 * `wasm64-core` (Memory64 leaf profile, 256-byte fixed slot) container bytes, authored field by field:
 *   0x0000..0x0007 : magic `\0asm` + version 1
 *   0x0008..0x0014 : Type section (padded size 7): 1 type `(i64, i64) -> (i64)`
 *   0x0015..0x001c : Function section (padded size 2): 1 func -> type 0
 *   0x001d..0x0026 : Memory section (padded size 4): 1 memory64 (flags 0x05), explicit max 1..1 pages
 *   0x0027..0x0042 : Export section (padded size 22): `"memory"` -> mem 0, `"leaf_main"` -> func 0
 *   0x0043..0x0049 : Code section header (padded size 262 = 1 + 5 + 256), count = 1
 *   0x004a..0x004e : Func 0 padded 5-byte LEB128 `body_size = 256` (`80 82 80 80 00`)
 *   0x004f..0x014e : Func 0 fixed 256-byte slot (`file_offset = 79`, `capacity = 256`)
 */
const WASM64_CORE_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 87 80 80 80 00                            ; type section, padded size 7",
  "000e: 01 60 02 7e 7e 01 7e                         ; 1 type: (i64, i64) -> (i64)",
  "0015: 03 82 80 80 80 00                            ; function section, padded size 2",
  "001b: 01 00                                        ; 1 func: type 0",
  "001d: 05 84 80 80 80 00                            ; memory section, padded size 4",
  "0023: 01 05 01 01                                  ; 1 memory64: min 1, max 1 page (64 KiB)",
  "0027: 07 96 80 80 80 00                            ; export section, padded size 22",
  "002d: 02                                           ; 2 exports",
  "002e: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "0037: 09 6c 65 61 66 5f 6d 61 69 6e 00 00          ; \"leaf_main\" -> func 0",
  "0043: 0a 86 82 80 80 00 01                         ; code section, padded size 262, 1 body",
  "004a: 80 82 80 80 00                               ; func 0 body_size = 256 (padded u32 LEB128)",
].join("\n");

/**
 * `wasm64-core-simd` (Memory64 SIMD profile, 8,192-byte fixed slot) container bytes:
 *   0x0000..0x0007 : magic `\0asm` + version 1
 *   0x0008..0x0014 : Type section (padded size 7): 1 type `(i64, i64) -> (i64)`
 *   0x0015..0x001c : Function section (padded size 2): 1 func -> type 0
 *   0x001d..0x0026 : Memory section (padded size 4): 1 memory64 (flags 0x05), explicit max 1..16 pages (1 MiB)
 *   0x0027..0x0042 : Export section (padded size 22): `"memory"` -> mem 0, `"simd_main"` -> func 0
 *   0x0043..0x0049 : Code section header (padded size 8198 = 1 + 5 + 8192), count = 1
 *   0x004a..0x004e : Func 0 padded 5-byte LEB128 `body_size = 8192` (`80 c0 80 80 00`)
 *   0x004f..0x204e : Func 0 fixed 8192-byte slot (`file_offset = 79`, `capacity = 8192`)
 */
const WASM64_CORE_SIMD_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 87 80 80 80 00                            ; type section, padded size 7",
  "000e: 01 60 02 7e 7e 01 7e                         ; 1 type: (i64, i64) -> (i64)",
  "0015: 03 82 80 80 80 00                            ; function section, padded size 2",
  "001b: 01 00                                        ; 1 func: type 0",
  "001d: 05 84 80 80 80 00                            ; memory section, padded size 4",
  "0023: 01 05 01 10                                  ; 1 memory64: min 1, max 16 pages (1 MiB)",
  "0027: 07 96 80 80 80 00                            ; export section, padded size 22",
  "002d: 02                                           ; 2 exports",
  "002e: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "0037: 09 73 69 6d 64 5f 6d 61 69 6e 00 00          ; \"simd_main\" -> func 0",
  "0043: 0a 86 c0 80 80 00 01                         ; code section, padded size 8198, 1 body",
  "004a: 80 c0 80 80 00                               ; func 0 body_size = 8192 (padded u32 LEB128)",
].join("\n");

/**
 * `wasm64-wasi` (Memory64 WASI preview1 profile, 8,192-byte fixed slot) container bytes:
 *   0x0000..0x0007 : magic `\0asm` + version 1
 *   0x0008..0x001d : Type section (padded size 16):
 *                    type 0 `(i32, i32, i32, i32) -> (i32)` (`fd_write`),
 *                    type 1 `(i32) -> ()` (`proc_exit`),
 *                    type 2 `() -> ()` (`_start`)
 *   0x001e..0x0069 : Import section (padded size 70):
 *                    func 0 `wasi_snapshot_preview1.fd_write` (type 0),
 *                    func 1 `wasi_snapshot_preview1.proc_exit` (type 1)
 *   0x006a..0x0071 : Function section (padded size 2): 1 defined func (func 2) -> type 2
 *   0x0072..0x007d : Memory section (padded size 6): 1 memory64 (flags 0x05), explicit max 1..65536 pages (4 GiB)
 *   0x007e..0x0096 : Export section (padded size 19): `"memory"` -> mem 0, `"_start"` -> func 2
 *   0x0097..0x009d : Code section header (padded size 8198 = 1 + 5 + 8192), count = 1
 *   0x009e..0x00a2 : Func 2 padded 5-byte LEB128 `body_size = 8192` (`80 c0 80 80 00`)
 *   0x00a3..0x20a2 : Func 2 fixed 8192-byte slot (`file_offset = 163`, `capacity = 8192`)
 */
const WASM64_WASI_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 90 80 80 80 00                            ; type section, padded size 16",
  "000e: 03                                           ; 3 types",
  "000f: 60 04 7f 7f 7f 7f 01 7f                      ; type 0: (i32, i32, i32, i32) -> (i32)",
  "0017: 60 01 7f 00                                  ; type 1: (i32) -> ()",
  "001b: 60 00 00                                     ; type 2: () -> ()",
  "001e: 02 c6 80 80 80 00                            ; import section, padded size 70",
  "0024: 02                                           ; 2 imports",
  "0025: 16 77 61 73 69 5f 73 6e 61 70 73 68 6f 74 5f 70 72 65 76 69 65 77 31 ; \"wasi_snapshot_preview1\"",
  "003c: 08 66 64 5f 77 72 69 74 65 00 00             ; \"fd_write\" -> func type 0",
  "0047: 16 77 61 73 69 5f 73 6e 61 70 73 68 6f 74 5f 70 72 65 76 69 65 77 31 ; \"wasi_snapshot_preview1\"",
  "005e: 09 70 72 6f 63 5f 65 78 69 74 00 01          ; \"proc_exit\" -> func type 1",
  "006a: 03 82 80 80 80 00                            ; function section, padded size 2",
  "0070: 01 02                                        ; 1 defined func (func 2): type 2",
  "0072: 05 86 80 80 80 00                            ; memory section, padded size 6",
  "0078: 01 05 01 80 80 04                            ; 1 memory64: min 1, max 65536 pages (4 GiB)",
  "007e: 07 93 80 80 80 00                            ; export section, padded size 19",
  "0084: 02                                           ; 2 exports",
  "0085: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "008e: 06 5f 73 74 61 72 74 00 02                   ; \"_start\" -> func 2",
  "0097: 0a 86 c0 80 80 00 01                         ; code section, padded size 8198, 1 body",
  "009e: 80 c0 80 80 00                               ; func 2 body_size = 8192 (padded u32 LEB128)",
].join("\n");

/**
 * `wasm64-browser` (Memory64 browser profile, 8,192-byte fixed slot, zero imports) container bytes:
 *   0x0000..0x0007 : magic `\0asm` + version 1
 *   0x0008..0x0014 : Type section (padded size 7): 1 type `(i64, i64) -> (i64)`
 *   0x0015..0x001c : Function section (padded size 2): 1 func -> type 0
 *   0x001d..0x0028 : Memory section (padded size 6): 1 memory64 (flags 0x05), explicit max 1..65536 pages (4 GiB)
 *   0x0029..0x003e : Export section (padded size 16): `"memory"` -> mem 0, `"run"` -> func 0
 *   0x003f..0x0045 : Code section header (padded size 8198 = 1 + 5 + 8192), count = 1
 *   0x0046..0x004a : Func 0 padded 5-byte LEB128 `body_size = 8192` (`80 c0 80 80 00`)
 *   0x004b..0x204a : Func 0 fixed 8192-byte slot (`file_offset = 75`, `capacity = 8192`)
 */
const WASM64_BROWSER_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 87 80 80 80 00                            ; type section, padded size 7",
  "000e: 01 60 02 7e 7e 01 7e                         ; 1 type: (i64, i64) -> (i64)",
  "0015: 03 82 80 80 80 00                            ; function section, padded size 2",
  "001b: 01 00                                        ; 1 func: type 0",
  "001d: 05 86 80 80 80 00                            ; memory section, padded size 6",
  "0023: 01 05 01 80 80 04                            ; 1 memory64: min 1, max 65536 pages (4 GiB)",
  "0029: 07 90 80 80 80 00                            ; export section, padded size 16",
  "002f: 02                                           ; 2 exports",
  "0030: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "0039: 03 72 75 6e 00 00                            ; \"run\" -> func 0",
  "003f: 0a 86 c0 80 80 00 01                         ; code section, padded size 8198, 1 body",
  "0046: 80 c0 80 80 00                               ; func 0 body_size = 8192 (padded u32 LEB128)",
].join("\n");

/**
 * Starter body for `wasm32-*-threads` templates: bounded 8-attempt atomic CAS increment on
 * `i32` at aligned shared-memory address `0`, returning the previous value (`grantEntryAbi = false`).
 */
const STARTER_ATOMIC_CAS32_HEX = [
  "0000: 01 02 7f                                     ; 2 locals of type i32 (retries, old)",
  "0003: 02 40                                        ; block $exit",
  "0005: 03 40                                        ; loop $retry",
  "0007: 41 00                                        ; i32.const 0 (aligned slot 0)",
  "0009: fe 10 02 00                                  ; i32.atomic.load align=2 offset=0",
  "000d: 22 03                                        ; local.tee 3 (old)",
  "000f: 41 00                                        ; i32.const 0",
  "0011: 20 03                                        ; local.get 3 (expected)",
  "0013: 20 03 41 01 6a                               ; old + 1 (replacement)",
  "0018: fe 48 02 00                                  ; i32.atomic.rmw.cmpxchg align=2 offset=0",
  "001c: 46                                           ; i32.eq (actual == old)",
  "001d: 0d 01                                        ; br_if $exit",
  "001f: 20 02 41 01 6a 22 02                         ; retries = retries + 1",
  "0026: 41 08 49                                     ; retries <u 8",
  "0029: 0d 00                                        ; br_if $retry",
  "002b: 0b                                           ; end loop",
  "002c: 0b                                           ; end block",
  "002d: 20 03                                        ; local.get 3 (return old)",
  "002f: 0f                                           ; return (slack 0x00 + closing 0x0b follow)",
].join("\n");

/**
 * Starter body for `wasm64-*-threads` templates: bounded 8-attempt atomic CAS increment on
 * `i64` at aligned shared-memory address `0`, returning the previous value (`grantEntryAbi = false`).
 */
const STARTER_ATOMIC_CAS64_HEX = [
  "0000: 01 02 7e                                     ; 2 locals of type i64 (retries, old)",
  "0003: 02 40                                        ; block $exit",
  "0005: 03 40                                        ; loop $retry",
  "0007: 42 00                                        ; i64.const 0 (aligned slot 0)",
  "0009: fe 11 03 00                                  ; i64.atomic.load align=3 offset=0",
  "000d: 22 03                                        ; local.tee 3 (old)",
  "000f: 42 00                                        ; i64.const 0",
  "0011: 20 03                                        ; local.get 3 (expected)",
  "0013: 20 03 42 01 7c                               ; old + 1 (replacement)",
  "0018: fe 49 03 00                                  ; i64.atomic.rmw.cmpxchg align=3 offset=0",
  "001c: 51                                           ; i64.eq (actual == old)",
  "001d: 0d 01                                        ; br_if $exit",
  "001f: 20 02 42 01 7c 22 02                         ; retries = retries + 1",
  "0026: 42 08 54                                     ; retries <u 8",
  "0029: 0d 00                                        ; br_if $retry",
  "002b: 0b                                           ; end loop",
  "002c: 0b                                           ; end block",
  "002d: 20 03                                        ; local.get 3 (return old)",
  "002f: 0f                                           ; return (slack 0x00 + closing 0x0b follow)",
].join("\n");

const WASM32_CORE_THREADS_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 87 80 80 80 00                            ; type section, padded size 7",
  "000e: 01 60 02 7f 7f 01 7f                         ; 1 type: (i32, i32) -> (i32)",
  "0015: 03 82 80 80 80 00                            ; function section, padded size 2",
  "001b: 01 00                                        ; 1 func: type 0",
  "001d: 05 84 80 80 80 00                            ; memory section, padded size 4",
  "0023: 01 03 01 10                                  ; 1 shared memory32: min 1, max 16 pages (1 MiB)",
  "0027: 07 99 80 80 80 00                            ; export section, padded size 25",
  "002d: 02                                           ; 2 exports",
  "002e: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "0037: 0c 74 68 72 65 61 64 73 5f 6d 61 69 6e 00 00 ; \"threads_main\" -> func 0",
  "0046: 0a 86 c0 80 80 00 01                         ; code section, padded size 8198, 1 body",
  "004d: 80 c0 80 80 00                               ; func 0 body_size = 8192 (padded u32 LEB128)",
].join("\n");

const WASM32_BROWSER_THREADS_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 87 80 80 80 00                            ; type section, padded size 7",
  "000e: 01 60 02 7f 7f 01 7f                         ; 1 type: (i32, i32) -> (i32)",
  "0015: 03 82 80 80 80 00                            ; function section, padded size 2",
  "001b: 01 00                                        ; 1 func: type 0",
  "001d: 05 85 80 80 80 00                            ; memory section, padded size 5",
  "0023: 01 03 01 80 02                               ; 1 shared memory32: min 1, max 256 pages (16 MiB)",
  "0028: 07 90 80 80 80 00                            ; export section, padded size 16",
  "002e: 02                                           ; 2 exports",
  "002f: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "0038: 03 72 75 6e 00 00                            ; \"run\" -> func 0",
  "003e: 0a 86 c0 80 80 00 01                         ; code section, padded size 8198, 1 body",
  "0045: 80 c0 80 80 00                               ; func 0 body_size = 8192 (padded u32 LEB128)",
].join("\n");

const WASM64_CORE_THREADS_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 87 80 80 80 00                            ; type section, padded size 7",
  "000e: 01 60 02 7e 7e 01 7e                         ; 1 type: (i64, i64) -> (i64)",
  "0015: 03 82 80 80 80 00                            ; function section, padded size 2",
  "001b: 01 00                                        ; 1 func: type 0",
  "001d: 05 84 80 80 80 00                            ; memory section, padded size 4",
  "0023: 01 07 01 10                                  ; 1 shared memory64: min 1, max 16 pages (1 MiB)",
  "0027: 07 99 80 80 80 00                            ; export section, padded size 25",
  "002d: 02                                           ; 2 exports",
  "002e: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "0037: 0c 74 68 72 65 61 64 73 5f 6d 61 69 6e 00 00 ; \"threads_main\" -> func 0",
  "0046: 0a 86 c0 80 80 00 01                         ; code section, padded size 8198, 1 body",
  "004d: 80 c0 80 80 00                               ; func 0 body_size = 8192 (padded u32 LEB128)",
].join("\n");

const WASM64_BROWSER_THREADS_HEADER = [
  "0000: 00 61 73 6d 01 00 00 00                      ; \\0asm, version 1",
  "0008: 01 87 80 80 80 00                            ; type section, padded size 7",
  "000e: 01 60 02 7e 7e 01 7e                         ; 1 type: (i64, i64) -> (i64)",
  "0015: 03 82 80 80 80 00                            ; function section, padded size 2",
  "001b: 01 00                                        ; 1 func: type 0",
  "001d: 05 86 80 80 80 00                            ; memory section, padded size 6",
  "0023: 01 07 01 80 80 04                            ; 1 shared memory64: min 1, max 65536 pages (4 GiB)",
  "0029: 07 90 80 80 80 00                            ; export section, padded size 16",
  "002f: 02                                           ; 2 exports",
  "0030: 06 6d 65 6d 6f 72 79 02 00                   ; \"memory\" -> memory 0",
  "0039: 03 72 75 6e 00 00                            ; \"run\" -> func 0",
  "003f: 0a 86 c0 80 80 00 01                         ; code section, padded size 8198, 1 body",
  "0046: 80 c0 80 80 00                               ; func 0 body_size = 8192 (padded u32 LEB128)",
].join("\n");

const WASM32_CORE_THREADS_INTENT = `# Intent

Verified WebAssembly 32-bit Threads module (\`wasm32-core-threads\`) with shared linear memory
(\`0x03\`, 1..16 pages) and a bounded 8-attempt atomic CAS increment on aligned slot 0.
`;

const WASM32_BROWSER_THREADS_INTENT = `# Intent

Verified WebAssembly 32-bit Browser Threads module (\`wasm32-browser-threads\`) with shared linear
memory (\`0x03\`, 1..256 pages) and a bounded 8-attempt atomic CAS increment on aligned slot 0.
`;

const WASM64_CORE_THREADS_INTENT = `# Intent

Verified WebAssembly 64-bit Threads module (\`wasm64-core-threads\`) with shared Memory64
(\`0x07\`, 1..16 pages) and a bounded 8-attempt atomic CAS increment on aligned slot 0.
`;

const WASM64_BROWSER_THREADS_INTENT = `# Intent

Verified WebAssembly 64-bit Browser Threads module (\`wasm64-browser-threads\`) with shared Memory64
(\`0x07\`, 1..65536 pages) and a bounded 8-attempt atomic CAS increment on aligned slot 0.
`;

export const WASM_TEMPLATES: readonly WasmTemplate[] = [
  {
    name: "wasm32-core",
    target: "wasm32-core",
    abi: "zerolang-wasm32-leaf-v1",
    summary: "a wasm32-core module with 1 page bounded memory and one 256-byte fixed leaf slot",
    range_id: "leaf_main",
    size_offset: 74,
    file_offset: 79,
    capacity: WASM_TEMPLATE_LEAF_SLOT_BYTES,
    header_hex: WASM32_CORE_HEADER,
    leaf_hex: STARTER_RETURN_LEN_HEX,
    starter: "returns the input length",
    intent: WASM_CORE_INTENT,
    tests: EMPTY_TESTS,
  },
  {
    name: "wasm32-core-simd",
    target: "wasm32-core",
    abi: "zerolang-wasm32-simd-v1",
    summary: "a wasm32-core SIMD module with 16-page bounded memory and one 8,192-byte fixed slot",
    range_id: "simd_main",
    size_offset: 74,
    file_offset: 79,
    capacity: WASM_TEMPLATE_MODULE_SLOT_BYTES,
    header_hex: WASM32_CORE_SIMD_HEADER,
    leaf_hex: STARTER_RETURN_LEN_HEX,
    starter: "returns the input length",
    intent: WASM_CORE_SIMD_INTENT,
    tests: EMPTY_TESTS,
  },
  {
    name: "wasm32-wasi",
    target: "wasm32-wasi",
    abi: "zerolang-wasm32-wasi-v1",
    summary: "a wasm32-wasi preview1 module with bounded 16 MiB memory and one 8,192-byte _start slot",
    range_id: "wasi_start",
    size_offset: 157,
    file_offset: 162,
    capacity: WASM_TEMPLATE_MODULE_SLOT_BYTES,
    header_hex: WASM32_WASI_HEADER,
    leaf_hex: STARTER_WASI_RETURN_HEX,
    starter: "returns cleanly from _start",
    intent: WASM_WASI_INTENT,
    tests: EMPTY_TESTS,
  },
  {
    name: "wasm32-browser",
    target: "wasm32-browser",
    abi: "zerolang-wasm32-browser-v1",
    summary: "a zero-import wasm32-browser module with bounded 16 MiB memory and one 8,192-byte run slot",
    range_id: "browser_run",
    size_offset: 69,
    file_offset: 74,
    capacity: WASM_TEMPLATE_MODULE_SLOT_BYTES,
    header_hex: WASM32_BROWSER_HEADER,
    leaf_hex: STARTER_RETURN_LEN_HEX,
    starter: "returns the input length",
    intent: WASM_BROWSER_INTENT,
    tests: EMPTY_TESTS,
  },
  {
    name: "wasm64-core",
    target: "wasm64-core",
    abi: "zerolang-wasm64-leaf-v1",
    summary: "a wasm64-core module with 1 page bounded Memory64 and one 256-byte fixed leaf slot",
    range_id: "leaf_main",
    size_offset: 74,
    file_offset: 79,
    capacity: WASM_TEMPLATE_LEAF_SLOT_BYTES,
    header_hex: WASM64_CORE_HEADER,
    leaf_hex: STARTER_RETURN_LEN_HEX,
    starter: "returns the input length",
    intent: WASM64_CORE_INTENT,
    tests: EMPTY_TESTS,
  },
  {
    name: "wasm64-core-simd",
    target: "wasm64-core",
    abi: "zerolang-wasm64-simd-v1",
    summary: "a wasm64-core SIMD module with 16-page bounded Memory64 and one 8,192-byte fixed slot",
    range_id: "simd_main",
    size_offset: 74,
    file_offset: 79,
    capacity: WASM_TEMPLATE_MODULE_SLOT_BYTES,
    header_hex: WASM64_CORE_SIMD_HEADER,
    leaf_hex: STARTER_RETURN_LEN_HEX,
    starter: "returns the input length",
    intent: WASM64_CORE_SIMD_INTENT,
    tests: EMPTY_TESTS,
  },
  {
    name: "wasm64-wasi",
    target: "wasm64-wasi",
    abi: "zerolang-wasm64-wasi-v1",
    summary: "a wasm64-wasi preview1 module with bounded 4 GiB Memory64 and one 8,192-byte _start slot",
    range_id: "wasi_start",
    size_offset: 158,
    file_offset: 163,
    capacity: WASM_TEMPLATE_MODULE_SLOT_BYTES,
    header_hex: WASM64_WASI_HEADER,
    leaf_hex: STARTER_WASI_RETURN_HEX,
    starter: "returns cleanly from _start",
    intent: WASM64_WASI_INTENT,
    tests: EMPTY_TESTS,
  },
  {
    name: "wasm64-browser",
    target: "wasm64-browser",
    abi: "zerolang-wasm64-browser-v1",
    summary: "a zero-import wasm64-browser module with bounded 4 GiB Memory64 and one 8,192-byte run slot",
    range_id: "browser_run",
    size_offset: 70,
    file_offset: 75,
    capacity: WASM_TEMPLATE_MODULE_SLOT_BYTES,
    header_hex: WASM64_BROWSER_HEADER,
    leaf_hex: STARTER_RETURN_LEN_HEX,
    starter: "returns the input length",
    intent: WASM64_BROWSER_INTENT,
    tests: EMPTY_TESTS,
  },
  {
    name: "wasm32-core-threads",
    target: "wasm32-core-threads",
    abi: "zerolang-wasm32-threads-v1",
    summary: "a wasm32-core-threads module with 1..16-page shared memory and one 8,192-byte atomic CAS slot",
    range_id: "threads_main",
    size_offset: 77,
    file_offset: 82,
    capacity: WASM_TEMPLATE_MODULE_SLOT_BYTES,
    header_hex: WASM32_CORE_THREADS_HEADER,
    leaf_hex: STARTER_ATOMIC_CAS32_HEX,
    starter: "atomically increments i32 at address 0 with a bounded 8-attempt CAS loop",
    intent: WASM32_CORE_THREADS_INTENT,
    tests: EMPTY_TESTS,
  },
  {
    name: "wasm32-browser-threads",
    target: "wasm32-browser-threads",
    abi: "zerolang-wasm32-browser-threads-v1",
    summary: "a zero-import wasm32-browser-threads module with 1..256-page shared memory and one 8,192-byte atomic CAS slot",
    range_id: "browser_threads_run",
    size_offset: 69,
    file_offset: 74,
    capacity: WASM_TEMPLATE_MODULE_SLOT_BYTES,
    header_hex: WASM32_BROWSER_THREADS_HEADER,
    leaf_hex: STARTER_ATOMIC_CAS32_HEX,
    starter: "atomically increments i32 at address 0 with a bounded 8-attempt CAS loop",
    intent: WASM32_BROWSER_THREADS_INTENT,
    tests: EMPTY_TESTS,
  },
  {
    name: "wasm64-core-threads",
    target: "wasm64-core-threads",
    abi: "zerolang-wasm64-threads-v1",
    summary: "a wasm64-core-threads module with 1..16-page shared Memory64 and one 8,192-byte atomic CAS slot",
    range_id: "threads_main",
    size_offset: 77,
    file_offset: 82,
    capacity: WASM_TEMPLATE_MODULE_SLOT_BYTES,
    header_hex: WASM64_CORE_THREADS_HEADER,
    leaf_hex: STARTER_ATOMIC_CAS64_HEX,
    starter: "atomically increments i64 at address 0 with a bounded 8-attempt CAS loop",
    intent: WASM64_CORE_THREADS_INTENT,
    tests: EMPTY_TESTS,
  },
  {
    name: "wasm64-browser-threads",
    target: "wasm64-browser-threads",
    abi: "zerolang-wasm64-browser-threads-v1",
    summary: "a zero-import wasm64-browser-threads module with 1..65536-page shared Memory64 and one 8,192-byte atomic CAS slot",
    range_id: "browser_threads_run",
    size_offset: 70,
    file_offset: 75,
    capacity: WASM_TEMPLATE_MODULE_SLOT_BYTES,
    header_hex: WASM64_BROWSER_THREADS_HEADER,
    leaf_hex: STARTER_ATOMIC_CAS64_HEX,
    starter: "atomically increments i64 at address 0 with a bounded 8-attempt CAS loop",
    intent: WASM64_BROWSER_THREADS_INTENT,
    tests: EMPTY_TESTS,
  },
];

export function findWasmTemplate(name: string): WasmTemplate | null {
  for (let i = 0; i < WASM_TEMPLATES.length; i++) {
    const tpl = WASM_TEMPLATES[i] as WasmTemplate;
    if (tpl.name === name) {
      return tpl;
    }
  }
  return null;
}

export function wasmTemplatesForTarget(target: WasmTargetId): WasmTemplate[] {
  const out: WasmTemplate[] = [];
  for (let i = 0; i < WASM_TEMPLATES.length; i++) {
    const tpl = WASM_TEMPLATES[i] as WasmTemplate;
    if (tpl.target === target) {
      out.push(tpl);
    }
  }
  return out;
}

/** Parses a wasm template's authored container bytes (offsets `0 .. file_offset - 1`). */
export function wasmTemplateHeader(template: WasmTemplate): number[] | null {
  const parsed = parseHexInput(template.header_hex);
  if (parsed.ok === false) {
    return null;
  }
  return parsed.bytes;
}

/** Parses a wasm template's authored starter function bytes. */
export function wasmTemplateStarter(template: WasmTemplate): number[] | null {
  const parsed = parseHexInput(template.leaf_hex);
  if (parsed.ok === false) {
    return null;
  }
  return parsed.bytes;
}

/**
 * Materializes a complete `.wasm` image from a template by copying its verbatim container
 * header, placing the authored starter (or caller-supplied function bytes) at `file_offset`,
 * filling slack `[usedLength .. capacity - 2]` with `0x00` (`unreachable`), and placing the
 * closing `0x0b` (`end`) at `capacity - 1`.
 */
export function materializeWasmTemplate(
  template: WasmTemplate,
  starterOverride?: readonly number[],
): WasmTemplateImageResult {
  const header = wasmTemplateHeader(template);
  if (header === null) {
    return { ok: false, code: "bad-hex", message: `template ${template.name} header is not valid hex` };
  }
  if (header.length !== template.file_offset) {
    return {
      ok: false,
      code: "slot-invalid",
      message: `template ${template.name} header length (${String(header.length)}) does not match file_offset (${String(template.file_offset)})`,
    };
  }
  if (template.size_offset + WASM_PADDED_U32_LEB_BYTES !== template.file_offset) {
    return {
      ok: false,
      code: "slot-invalid",
      message: `template ${template.name} size_offset + 5 does not equal file_offset`,
    };
  }

  let bodyBytes: readonly number[];
  if (starterOverride !== undefined) {
    bodyBytes = starterOverride;
  } else {
    const starter = wasmTemplateStarter(template);
    if (starter === null) {
      return { ok: false, code: "bad-hex", message: `template ${template.name} starter is not valid hex` };
    }
    bodyBytes = starter;
  }

  // Reserve the final byte of the fixed slot for closing `0x0b` (end).
  if (bodyBytes.length > template.capacity - 1) {
    return {
      ok: false,
      code: "capacity-overflow",
      message:
        `function body (${String(bodyBytes.length)} bytes) exceeds ${template.name} usable slot capacity ` +
        `${String(template.capacity - 1)} bytes (1 byte reserved for closing 0x0b end)`,
    };
  }

  const totalLen = template.file_offset + template.capacity;
  const bytes: number[] = new Array<number>(totalLen).fill(WASM_TRAP_BYTE);
  for (let i = 0; i < header.length; i++) {
    bytes[i] = header[i] as number;
  }
  for (let i = 0; i < bodyBytes.length; i++) {
    bytes[template.file_offset + i] = bodyBytes[i] as number;
  }
  bytes[totalLen - 1] = WASM_END_BYTE;

  const slot: WasmSlotSpec = {
    funcIndex: 0,
    sizeOffset: template.size_offset,
    bodyOffset: template.file_offset,
    capacity: template.capacity,
    usedLength: bodyBytes.length,
  };
  const checked = validateWasmSlotHeader(bytes, slot);
  if (checked.ok === false) {
    return { ok: false, code: checked.code, message: checked.message };
  }
  return { ok: true, bytes, usedLength: bodyBytes.length, slot };
}

/**
 * Verifies that every section size header in a materialized `.wasm` template image uses a
 * 5-byte padded unsigned 32-bit LEB128 and spans the exact image length.
 */
export function validatePaddedWasmContainer(bytes: readonly number[]): { ok: true; sections: number } | { ok: false; code: string; message: string; offset: number } {
  if (bytes.length < 8) {
    return { ok: false, code: "wasm-truncated", message: "wasm container shorter than 8 bytes", offset: 0 };
  }
  for (let i = 0; i < 4; i++) {
    if ((bytes[i] as number) !== (WASM_MAGIC[i] as number)) {
      return { ok: false, code: "wasm-bad-magic", message: "invalid wasm magic header", offset: 0 };
    }
    if ((bytes[4 + i] as number) !== (WASM_VERSION[i] as number)) {
      return { ok: false, code: "wasm-bad-version", message: "invalid wasm version header", offset: 4 };
    }
  }
  let pos = 8;
  let sections = 0;
  while (pos < bytes.length) {
    const id = bytes[pos] as number;
    if (id > 12) {
      return { ok: false, code: "wasm-unknown-section", message: `unknown section id ${String(id)}`, offset: pos };
    }
    const sizeOff = pos + 1;
    const dec = decodePaddedU32Leb(bytes, sizeOff);
    if (dec.ok === false) {
      return { ok: false, code: dec.code, message: dec.message, offset: dec.offset };
    }
    const nextPos = sizeOff + WASM_PADDED_U32_LEB_BYTES + dec.value;
    if (nextPos > bytes.length) {
      return { ok: false, code: "wasm-truncated", message: `section ${String(id)} overflows container`, offset: sizeOff };
    }
    pos = nextPos;
    sections += 1;
  }
  return { ok: true, sections };
}
