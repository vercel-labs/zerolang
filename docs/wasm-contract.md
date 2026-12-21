# WebAssembly Artifact Contract (v1)

This document is normative for WebAssembly targets in zerolang: `wasm32` (32-bit memory index) and `wasm64` (memory64, 64-bit memory index). A `.wasm` artifact that does not satisfy this contract is refused rather than repaired.

Native ELF64 programs remain Linux-only (`linux-x86_64` and `linux-aarch64`, governed by `docs/artifact-contract.md`). WebAssembly targets use the WebAssembly binary module format (magic `00 61 73 6d`, version `01 00 00 00`) and 65,536-byte pages. `wasm32` memories use a 32-bit index. `wasm64` memories use memory64.

The no-generated-code rule in `AGENTS.md` applies without exception. Bytes in a `.wasm` image are authored directly or placed unmodified from the catalog. `zero` never assembles, compiles, synthesizes, or relocates WebAssembly instructions.

## 1. Execution model and reference oracles

`zero` links no native WebAssembly engine. Execution of `.wasm` artifacts uses `zero`'s own TypeScript interpreter inside the toolchain binary.

External engines and validators (Wasmtime, V8, and `wasm-tools`) are CI reference oracles only. They cross-check binary validation, padded LEB128 acceptance, and interpreter semantics in continuous integration, and `zero` never links them or requires them at runtime.

## 2. Targets and profiles

Three `wasm32` targets and three `wasm64` targets are defined, eight profiles in all. Every profile caps a project image at `1,048,576` bytes (1 MiB, matching `MAX_IMAGE_BYTES`) and uses `0x00` (`unreachable`) as its trap and slack byte. A `wasm64` profile matches the `wasm32` profile of the same role and requires a memory64 index. Section 7 states the address-type rules.

| Target | Profile / ABI | Max slot bytes | SIMD (`v128`) | Imports | Memory ceiling | Fixture |
| --- | --- | --- | --- | --- | --- | --- |
| `wasm32-core` | `zerolang-wasm32-leaf-v1` | 256 | no | none | 1 page (64 KiB), explicit `max`, no `memory.grow` | none |
| `wasm32-core` | `zerolang-wasm32-simd-v1` | 8192 | yes (`0xfd`) | none | 16 pages (1 MiB), explicit `max`, no `memory.grow` | none |
| `wasm32-wasi` | `zerolang-wasm32-wasi-v1` | 8192 | yes (`0xfd`) | `wasi_snapshot_preview1` (18-function allowlist) | 256 pages (16 MiB), explicit `max` | read-only `/fixture` at fd 3 |
| `wasm32-browser` | `zerolang-wasm32-browser-v1` | 8192 | yes (`0xfd`) | none (all WASI imports refused) | 256 pages (16 MiB), explicit `max`, no `memory.grow` | none |
| `wasm64-core` | `zerolang-wasm64-leaf-v1` | 256 | no | none | 1 page (64 KiB), memory64, explicit `max`, no `memory.grow` | none |
| `wasm64-core` | `zerolang-wasm64-simd-v1` | 8192 | yes (`0xfd`) | none | 16 pages (1 MiB), memory64, explicit `max`, no `memory.grow` | none |
| `wasm64-wasi` | `zerolang-wasm64-wasi-v1` | 8192 | yes (`0xfd`) | `wasi_snapshot_preview1` (18-function memory64 allowlist) | 256 pages (16 MiB), memory64, explicit `max` | read-only `/fixture` at fd 3 |
| `wasm64-browser` | `zerolang-wasm64-browser-v1` | 8192 | yes (`0xfd`) | none (all WASI imports refused) | 256 pages (16 MiB), memory64, explicit `max`, no `memory.grow` | none |

### `wasm32-core`

`wasm32-core` targets standalone computational functions and modules with zero host imports.

- `zerolang-wasm32-leaf-v1` reserves a 256-byte fixed function slot, allows scalar WebAssembly 1.0 instructions (`i32`, `i64`, `f32`, `f64`), refuses `v128` SIMD instructions, caps value stack depth at 64, call depth at 16, and locals at 64, and allows side-effect class `pure`.
- `zerolang-wasm32-simd-v1` reserves an 8,192-byte (8 KiB) fixed function slot, adds fixed-width 128-bit WebAssembly SIMD (`v128`, `0xfd` prefix), caps value stack depth at 256, call depth at 64, and locals at 256, and allows side-effect classes `pure`, `mem_write`, and `stateful_arena`.

### `wasm32-wasi`

`wasm32-wasi` targets CLI and data-processing modules running under WASI preview1 (`wasi_snapshot_preview1`).

- Every import must be a function import from module `wasi_snapshot_preview1` whose name is in the 18-function allowlist in Section 4 and whose declared WebAssembly type matches the exact WASI preview1 signature.
- Imports from any other module (including `wasi_unstable` and `wasi:*`) and all non-function imports are refused.
- A read-only fixture directory is preopened at file descriptor `3` under the path `/fixture`. No other directory is preopened.
- Linear memory must declare an explicit `max` limit at or below 256 pages (16 MiB).

### `wasm32-browser`

`wasm32-browser` targets browser-embeddable modules with zero WASI dependency and bounded linear memory.

- Every WASI import (`wasi_snapshot_preview1`, `wasi_unstable`, or any `wasi:*` module) is refused with `wasi-import-disallowed`.
- All other imports are refused with `import-not-allowed`. Modules communicate through exported functions and linear memory only.
- Linear memory must declare an explicit `max` limit (`limits.flags = 0x01`) with `0 <= min <= max <= 256` pages (16 MiB), and `memory.grow` is refused.

## 3. Fixed-size function slots and padded LEB128 sizes

Edits to one function range must never shift byte offsets in any other function or section of a `.wasm` file. To keep every file offset invariant across edits, zerolang uses fixed-size function slots with 5-byte padded unsigned 32-bit LEB128 size headers.

### Padded 5-byte `u32` LEB128

The WebAssembly 1.0 binary specification permits non-minimal unsigned LEB128 encodings up to `ceil(32 / 7) = 5` bytes for `u32` values whenever the fifth byte has its upper four bits clear (`<= 0x0f`).

In a zerolang `.wasm` container, every section byte size and every function `body_size` in the Code section (section ID `10`) is encoded as exactly 5 bytes:

```text non-leaf
byte 0 = (value & 0x7f) | 0x80
byte 1 = ((value >>> 7) & 0x7f) | 0x80
byte 2 = ((value >>> 14) & 0x7f) | 0x80
byte 3 = ((value >>> 21) & 0x7f) | 0x80
byte 4 = (value >>> 28) & 0x0f
```

For example, a 256-byte slot encodes `body_size = 256` as `80 82 80 80 00`, and an 8,192-byte slot encodes `body_size = 8192` as `80 c0 80 80 00`. Decoders refuse truncated headers (`leb128-truncated`), minimal or short headers under 5 bytes (`leb128-unpadded`), and fifth bytes above `0x0f` (`leb128-overflow`).

### Function slot byte layout

A Code section function slot of fixed capacity `C` (`C >= 2`, bounded by `profile.maxSlotBytes`) occupies `5 + C` bytes in the `.wasm` file:

```text non-leaf
offset -5 .. -1 : 5-byte padded u32 LEB128 equal to C
offset  0 .. U-1: authored function bytes (vec(locals) + instructions)
offset  U .. C-2: slack bytes, every byte must be 0x00 (unreachable)
offset C-1      : closing 0x0b (end) opcode
```

- `U` is `used_length` (`0 <= U <= C`).
- Whenever slack bytes exist (`U < C - 1`), the authored instructions end with an unconditional control transfer such as `return` (`0x0f`) or `unreachable` (`0x00`). In WebAssembly validation, the operand stack enters polymorphic state after an unconditional transfer, so any number of `0x00` (`unreachable`) slack bytes followed by the final `0x0b` (`end`) at offset `C - 1` validates under standard WebAssembly 1.0 rules and traps if reached at runtime.
- An unpopulated slot (`U = 0`) holds `0x00` across offsets `0 .. C - 2` (byte `0` decodes as zero local declarations, followed by `unreachable` instructions) and `0x0b` (`end`) at offset `C - 1`. That slot validates for every function signature and traps immediately if invoked.
- Any non-`0x00` byte in slack is refused as `outside-span-changed`. A missing `0x0b` at offset `C - 1` is refused as `slot-missing-end`. A 5-byte size header that does not equal `C` is refused as `slot-size-mismatch`.
- In a standalone raw range outside a `.wasm` container, unused bytes from `used_length` to `capacity` are all `0x00` (`unreachable`).

## 4. `wasm32-wasi` 18-function preview1 allowlist

`wasm32-wasi` imports are limited to the following 18 functions from module `wasi_snapshot_preview1`. Every function must match its declared parameter and result types exactly.

| # | Function | Parameters | Results | Category | Policy |
| --- | --- | --- | --- | --- | --- |
| 1 | `args_get` | `i32, i32` | `i32` | `args` | read CLI arguments |
| 2 | `args_sizes_get` | `i32, i32` | `i32` | `args` | query CLI argument sizes |
| 3 | `environ_get` | `i32, i32` | `i32` | `environ` | read empty environment |
| 4 | `environ_sizes_get` | `i32, i32` | `i32` | `environ` | query empty environment sizes |
| 5 | `clock_time_get` | `i32, i64, i32` | `i32` | `clock` | read monotonic or realtime clock |
| 6 | `fd_close` | `i32` | `i32` | `fd` | close open descriptor |
| 7 | `fd_fdstat_get` | `i32, i32` | `i32` | `fd` | inspect descriptor type and rights |
| 8 | `fd_filestat_get` | `i32, i32` | `i32` | `fd` | inspect file size and metadata |
| 9 | `fd_prestat_get` | `i32, i32` | `i32` | `fd` | query preopen table (fd 3 is `/fixture`) |
| 10 | `fd_prestat_dir_name` | `i32, i32, i32` | `i32` | `fd` | read preopen path (`/fixture`) |
| 11 | `fd_read` | `i32, i32, i32, i32` | `i32` | `fd` | read stdin (fd 0) or open `/fixture` file |
| 12 | `fd_readdir` | `i32, i32, i32, i64, i32` | `i32` | `fd` | list directory entries under `/fixture` |
| 13 | `fd_seek` | `i32, i64, i32, i32` | `i32` | `fd` | seek inside open `/fixture` file |
| 14 | `fd_write` | `i32, i32, i32, i32` | `i32` | `fd` | write stdout (fd 1) or stderr (fd 2) only |
| 15 | `path_filestat_get` | `i32, i32, i32, i32, i32` | `i32` | `path` | stat path beneath `/fixture` |
| 16 | `path_open` | `i32, i32, i32, i32, i32, i64, i64, i32, i32` | `i32` | `path` | open file or directory read-only under `/fixture` |
| 17 | `proc_exit` | `i32` | none | `proc` | terminate module with exit status |
| 18 | `random_get` | `i32, i32` | `i32` | `random` | fill buffer from bounded entropy source |

### Read-only `/fixture` enforcement

- File descriptors `0`, `1`, and `2` map to `stdin`, `stdout`, and `stderr`. File descriptor `3` is the single preopened directory `/fixture` with read-only rights.
- `fd_write` is permitted only on fd `1` and fd `2`. Writing to fd `3` or any descriptor opened beneath `/fixture` fails with `EBADF` or `EACCES`.
- `path_open` refuses `O_CREAT`, `O_TRUNC`, any write right in `fs_rights_base` or `fs_rights_inheriting`, absolute paths, `..` traversal outside `/fixture`, and symbolic links whose target leaves `/fixture`.
- All mutating filesystem calls (`path_create_directory`, `path_unlink_file`, `path_remove_directory`, `path_rename`, `path_symlink`, `path_link`, `fd_pwrite`, `fd_allocate`, `fd_sync`, `fd_datasync`, `fd_filestat_set_size`, `fd_filestat_set_times`, `fd_fdstat_set_flags`, `fd_fdstat_set_rights`, `fd_renumber`), socket calls (`sock_*`), and signal or scheduler calls (`proc_raise`, `poll_oneoff`, `sched_yield`) are excluded from the allowlist and refused at import validation.

## 5. Memory, safety, and resource bounds

- Single linear memory (`memory` index `0`). Shared memories and threads/atomics are refused. A `wasm32` profile refuses memory64 with `memory64-disallowed`. A `wasm64` profile requires memory64 and refuses a 32-bit memory index with `memory64-required`.
- Every defined or imported memory must carry an explicit `max` page limit (`limits.flags = 0x01` on wasm32, `0x05` on wasm64) with `0 <= min <= max <= profile.memory.maxPages`. Unbounded memories are refused as `memory-unbounded`, and limits above the profile ceiling are refused as `memory-limit-exceeded`. A memory64 page count whose high 32 bits are nonzero is refused at decode as `wasm-invalid-limits`.
- Range tables in `project.json` and `receipt.json` follow the same schema (`zerolang-project-v1` and `zerolang-receipt-v1`) as `docs/artifact-contract.md`, parameterized by `target` and `abi`.
- `zero verify-leaf --target <id> [--profile <id>]` and `zero verify-wasm-leaf --target <id> [--profile <id>]` validate the `(target, abi)` pairing and enforce the target's slot byte cap before verification. `zero create --target <id> [--abi <id>]` validates the pairing too, then refuses a WebAssembly target with `target-not-implemented` because a WebAssembly project image has no whole-project verifier in this build. See section 6.

## 6. Current implementation status

This build implements:

- Target and profile definitions for `wasm32-core`, `wasm32-wasi`, `wasm32-browser`, `wasm64-core`,
  `wasm64-wasi`, and `wasm64-browser`, plus the padded 5-byte `u32` LEB128 encoding, fixed-size
  function slots and `0x00` slack, the 18-function WASI preview1 allowlist (32-bit and memory64
  signatures), and the import and memory policy validators.
- The WebAssembly Core and SIMD decoder and module validator, run through a second independent
  decoder with a disagreement refused. `zero validate-wasm` reports the module facts and the first
  refusal, including `--require-padded` and a target or profile.
- The static verifier for wasm32 and wasm64 functions: the profile's instruction allowlist, bounded loops,
  direct calls against a call table, reference types, memory sub-regions, WASI memory effects,
  indirect calls, `memory.grow`, and 32-bit wrap bounds. `zero verify-wasm-leaf` takes a module, a
  framed hex source, or one function body as hex.
- The TypeScript interpreter, which steps a module with fuel, wall-clock, memory, and call-depth
  limits. `zero trace` reports every step, the call graph, memory events, and the machine at the
  stop, and takes breakpoints, watchpoints, and a source map. Every wasm tool that maps an offset
  to a line of `--source` (`trace`, `fuzz --wasm`, and `profile --wasm`) refuses a source whose
  bytes differ from the module's at the first differing offset with `source-image-mismatch`, and a
  source longer than the module with `source-length-mismatch`, before the module runs.
- `fmt`, `lint`, `lint-offsets`, `offset propose`, and `pack` for a wasm32 or wasm64 hex source, selected by
  `--target`. `--target wasm32` remains an alias for any WebAssembly target id.
- `zero fuzz --wasm` and `zero profile --wasm`, which fuzz and profile `.wasm` modules directly on
  the built-in interpreter with deterministic seeding, crash shrinking, per-function and per-opcode
  step counts, and `--source` line mapping.

This build does not yet wire a WebAssembly target into the project commands. `zero new --template
wasm32-*` or `wasm64-*`, `zero create --target wasm32-*` or `wasm64-*`, `zero write`, `zero edit`,
and `zero test` on a project whose `target` is a WebAssembly target refuse with exit code `1` and
code `target-not-implemented`, because publishing a revision needs a whole-project verifier and the
wasm verifier checks a module from its bytes.

`zero --experimental=prove prove --target wasm32` stays limited to wasm32. A wasm64 target is a usage error.

## 7. `wasm64` (memory64)

`wasm64-core`, `wasm64-wasi`, and `wasm64-browser` use the same slot sizes, page ceilings, trap byte, and command surface as the matching `wasm32` targets. The memory index type is `i64`.

- Memory limit flags `0x04` (minimum only) and `0x05` (minimum and maximum) select memory64. The page count is a `u64`. Flags `0x02`, `0x03`, `0x06`, and `0x07` (shared) stay refused. Table limits accept only `0x00` and `0x01`.
- Every `memarg` offset is a `u64`. An offset that fits in `u32` keeps the canonical text `align=N offset=M`. An offset at or above 2^32 is `align=N offset=<hi hex>:<lo hex>`. On a 32-bit memory, an offset at or above 2^32 is rejected by validation (`wasm-invalid-immediate`).
- Loads, stores, `memory.size`, `memory.grow`, SIMD memory accesses, `memory.copy`, and `memory.fill` use the memory's index type. `memory.init` takes an index destination and `i32` offset and size. Table operations and `call_indirect` stay `i32`. An active data segment's offset expression has the memory's index type.
- The interpreter adds a memory64 address and its memarg offset as unbounded unsigned integers. The sum does not wrap modulo 2^32 or 2^64. A sum that overflows 2^64, or that does not contain the access inside the instantiated memory, traps as `out-of-bounds-memory-access`. The same rule covers SIMD memory accesses, `memory.copy`, `memory.fill`, `memory.init`, and active data segments, including a zero length at an address that is already out of bounds. A zero length at an address inside the memory, or exactly at its end, is in bounds. `memory.grow` failure is the index type's `-1` (`i64` is `0xffffffff` in both halves). `memory.size` returns an `i64` page count.
- The verifier proves a memory64 access only when the address and offset are both known to fit in 32 bits and the resulting range lies inside the memory bound. An `i64` with a nonzero high half, including a memarg offset at or above 2^32, is `memory-out-of-bounds`. `i64.const` with a zero high half tracks that narrow value. `i64.add` and `i64.sub` track a narrow result only when the sum or difference cannot overflow or underflow 32 bits; `i64.add(0xffffffff, 1)` and `i64.sub(0, 1)` are unproven. `i64.extend_i32_u` (`0xad`) keeps the unsigned magnitude. `i64.extend_i32_s` (`0xac`) keeps it only when every value in the range is non-negative (`hi <= 0x7fffffff`); a range that can have bit 31 set is unproven. A `(i64, i64)` leaf export receives the same pointer and length grant a `(i32, i32)` leaf receives on wasm32.
- `wasm64-wasi` uses the same 18 `wasi_snapshot_preview1` names. Pointer and `size_t` parameters are `i64`. File descriptors, flags, and `errno` stay `i32`. When sub-regions are declared, an iovec stride is 16 bytes, a `prestat` is 16 bytes, and a `size_t` write is 8 bytes. `fdstat` stays 24 bytes and `filestat` stays 64.
