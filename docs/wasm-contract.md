# WebAssembly (`wasm32` / `wasm64`) Artifact Contract (v1)

This document is normative for WebAssembly (`wasm32` and `wasm64`) targets in zerolang. A `.wasm` artifact that does not satisfy this contract is refused rather than repaired.

Native ELF64 programs remain Linux-only (`linux-x86_64` and `linux-aarch64`, governed by `docs/artifact-contract.md`). WebAssembly targets use the WebAssembly binary module format (magic `00 61 73 6d`, version `01 00 00 00`, linear memory with 65,536-byte pages: 32-bit `i32` addressing on `wasm32-*`, 64-bit `i64` Memory64 addressing on `wasm64-*`).

The no-generated-code rule in `AGENTS.md` applies without exception. Bytes in a `.wasm` image are authored directly or placed unmodified from the catalog. `zero` never assembles, compiles, synthesizes, or relocates WebAssembly instructions.

## 1. Execution model and reference oracles

`zero` links no native WebAssembly engine. Execution of `.wasm` artifacts uses `zero`'s own TypeScript interpreter inside the toolchain binary.

External engines and validators (Wasmtime, V8, and `wasm-tools`) are CI reference oracles only. They cross-check binary validation, padded LEB128 acceptance, and interpreter semantics in continuous integration, and `zero` never links them or requires them at runtime.

## 2. Targets and profiles

Five `wasm32` targets (eight profiles) and five `wasm64` targets (six profiles) are defined. Every profile caps a project image at `1,048,576` bytes (1 MiB, matching `MAX_IMAGE_BYTES`) and uses `0x00` (`unreachable`) as its trap and slack byte.

| Target | Profile / ABI | Max slot bytes | SIMD (`v128`) | Threads (`0xfe`) | Imports | Memory ceiling | Fixture |
| --- | --- | --- | --- | --- | --- | --- | --- |
| `wasm32-core` | `zerolang-wasm32-leaf-v1` | 4096 | no | no | none | 1 page (64 KiB), explicit `max`, no `memory.grow` | none |
| `wasm32-core` | `zerolang-wasm32-simd-v1` | 65536 | yes (`0xfd`) | no | none | 16 pages (1 MiB), explicit `max`, no `memory.grow` | none |
| `wasm32-wasi` | `zerolang-wasm32-wasi-v1` | 65536 | yes (`0xfd`) | no | `wasi_snapshot_preview1` (22-function baseline + opt-in `--wasi-grant`) | 256 pages (16 MiB), explicit `max` | read-only `/fixture` at fd 3 |
| `wasm32-browser` | `zerolang-wasm32-browser-v1` | 65536 | yes (`0xfd`) | no | none (all WASI imports refused) | 256 pages (16 MiB), explicit `max`, no `memory.grow` | none |
| `wasm32-browser` | `zerolang-wasm32-kernel-v1` | 65536 | yes (`0xfd`) | no | optional unshared `env.memory` (`0x01`), all WASI/other imports refused; strict kernel policy (no `start`, active data, mutable globals, or unproved trapping scalar ops) | 65,536 pages (4 GiB), explicit `max`, no `memory.grow` | none |
| `wasm32-core-threads` | `zerolang-wasm32-threads-v1` | 65536 | yes (`0xfd`) | yes (`0xfe`) | optional shared `env.memory` (`0x03`) | 16 pages (1 MiB), explicit `max`, shared or unshared, no `memory.grow` | none |
| `wasm32-browser-threads` | `zerolang-wasm32-browser-threads-v1` | 65536 | yes (`0xfd`) | yes (`0xfe`) | optional shared `env.memory` (`0x03`), all WASI refused | 256 pages (16 MiB), explicit `max`, shared (`0x03`) required, no `memory.grow` | none |
| `wasm32-browser-threads` | `zerolang-wasm32-kernel-threads-v1` | 65536 | yes (`0xfd`) | yes (`0xfe`) | optional shared `env.memory` (`0x03`), all WASI/other imports refused; strict kernel policy (no `start`, active data, mutable globals, or unproved trapping scalar ops) | 65,536 pages (4 GiB), explicit `max`, shared (`0x03`) required, no `memory.grow` | none |
| `wasm64-core` | `zerolang-wasm64-leaf-v1` | 4096 | no | no | none | 1 page (64 KiB), `memory64` explicit `max`, no `memory.grow` | none |
| `wasm64-core` | `zerolang-wasm64-simd-v1` | 65536 | yes (`0xfd`) | no | none | 16 pages (1 MiB), `memory64` explicit `max`, no `memory.grow` | none |
| `wasm64-wasi` | `zerolang-wasm64-wasi-v1` | 65536 | yes (`0xfd`) | no | `wasi_snapshot_preview1` (22-function baseline + opt-in `--wasi-grant`) | 65,536 pages (4 GiB), `memory64` explicit `max` | read-only `/fixture` at fd 3 |
| `wasm64-browser` | `zerolang-wasm64-browser-v1` | 65536 | yes (`0xfd`) | no | none (all WASI imports refused) | 262,144 pages (16 GiB), `memory64` explicit `max`, no `memory.grow` | none |
| `wasm64-core-threads` | `zerolang-wasm64-threads-v1` | 65536 | yes (`0xfd`) | yes (`0xfe`) | optional shared `env.memory` (`0x07`) | 16 pages (1 MiB), `memory64` explicit `max`, shared or unshared, no `memory.grow` | none |
| `wasm64-browser-threads` | `zerolang-wasm64-browser-threads-v1` | 65536 | yes (`0xfd`) | yes (`0xfe`) | optional shared `env.memory` (`0x07`), all WASI refused | 262,144 pages (16 GiB), `memory64` explicit `max`, shared (`0x07`) required, no `memory.grow` | none |

### `wasm32-core`

`wasm32-core` targets standalone computational functions and modules with zero host imports.

- `zerolang-wasm32-leaf-v1` allows function slots up to 4,096 bytes (4 KiB), allows scalar WebAssembly 1.0 instructions (`i32`, `i64`, `f32`, `f64`), refuses `v128` SIMD instructions, caps value stack depth at 256, call depth at 64, control nesting at 1,024, and locals at 256, and allows side-effect class `pure`.
- `zerolang-wasm32-simd-v1` allows function slots up to 65,536 bytes (64 KiB), adds fixed-width 128-bit WebAssembly SIMD (`v128`, `0xfd` prefix), caps value stack depth at 1,024, call depth at 256, control nesting at 1,024, and locals at 1,024, and allows side-effect classes `pure`, `mem_write`, and `stateful_arena`.

### `wasm32-wasi` and `wasm64-wasi`

`wasm32-wasi` and `wasm64-wasi` target CLI and data-processing modules running under WASI preview1 (`wasi_snapshot_preview1`).

- Every import must be a function import from module `wasi_snapshot_preview1` whose name is in the 22-function baseline allowlist in Section 4 (or in the opt-in capability tier enabled by `--wasi-grant fs-write` / `--wasi-grant poll`) and whose declared WebAssembly type matches the exact WASI preview1 signature.
- Imports from any other module (including `wasi_unstable` and `wasi:*`) and all non-function imports are refused. Passing `--wasi-grant` on a non-WASI profile or unprofiled check is refused fail-closed with `wasi-grant-disallowed`.
- A read-only fixture directory is preopened at file descriptor `3` under the path `/fixture`. No other directory is preopened unless `--wasi-grant fs-write` is explicitly supplied.
- `wasm32-wasi` caps linear memory at 256 pages (16 MiB); `wasm64-wasi` uses Memory64 (`limits.flags = 0x05`) capped at 65,536 pages (4 GiB, keeping all addresses within the 32-bit WASI preview1 pointer space).

### `wasm32-browser`

`wasm32-browser` targets browser-embeddable modules with zero WASI dependency and bounded linear memory.

- Every WASI import (`wasi_snapshot_preview1`, `wasi_unstable`, or any `wasi:*` module) is refused with `wasi-import-disallowed`.
- All other imports are refused by default with `import-not-allowed`. Modules communicate through exported functions and linear memory unless an operator explicitly supplies an attested `zerolang-wasm-host-imports-v1` manifest via `--host-imports-file <path>` declaring four independent effect axes (`memory_effect`, `global_effect`, `table_effect`, `reentry`) plus `declared_spans` for every host function. Verifier checks every declared buffer span at both direct `call` and `call_indirect`, refuses `table_effect: "write"` when `call_indirect` requires immutable tables, refuses `reentry: "may_reenter"`, records `hostImportAssumptions` in the verification report, and wraps runtime callbacks via `wrapBoundedBrowserHostCallback` so host code receives only isolated copies of its declared spans and passes `externref` handles opaquely without allowing memory dereference (`opaque-ref-memory-access`).
- Linear memory must declare an explicit `max` limit (`limits.flags = 0x01`) with `0 <= min <= max <= 256` pages (16 MiB). `memory.grow` is refused by default, and may be enabled with `--allow-bounded-memory-grow` when every growth delta and cumulative growth across callees and `start` is statically proved within `max - min` (never inside loops).

### `wasm64-core`, `wasm64-wasi`, and `wasm64-browser`

`wasm64-core`, `wasm64-wasi`, and `wasm64-browser` mirror `wasm32-core`, `wasm32-wasi`, and `wasm32-browser` with 64-bit WebAssembly Memory64 linear memory (`limits.flags = 0x05`, unsigned 64-bit LEB128 limits and `memarg` offsets, `i64` addresses on scalar/SIMD loads and stores, `memory.size`, `memory.grow`, active data segment offsets, and bulk memory operations `memory.fill` `[i64, i32, i64]`, `memory.copy` `[i64, i64, i64]`, and `memory.init` `[i64, i32, i32]`).

- `wasm64-wasi` caps Memory64 linear memory at 65,536 pages (4 GiB) and enforces canonical 32-bit WASI preview1 (`wasi_snapshot_preview1`) import signatures with 32-bit non-wrapping pointer bounds checks.
- `wasm64-browser` caps linear memory at 262,144 pages (16 GiB, matching V8 `kV8MaxWasmMemory64Pages` and SpiderMonkey `MaxMemory64PagesValidation`) and refuses all host and WASI imports unless attested via `--host-imports-file`; `memory.grow` is refused by default and opt-in bounded via `--allow-bounded-memory-grow` (always refused on leaf profiles and all shared/threads profiles).
- Tables remain 32-bit (`table64` flags `0x04`/`0x05` on tables are refused).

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

## 4. `wasm32-wasi` / `wasm64-wasi` 22-function baseline preview1 allowlist

`wasm32-wasi` and `wasm64-wasi` baseline imports are limited to the following 22 functions from module `wasi_snapshot_preview1`. Every function must match its declared parameter and result types exactly.

| # | Function | Parameters | Results | Category | Policy |
| --- | --- | --- | --- | --- | --- |
| 1 | `args_get` | `i32, i32` | `i32` | `args` | read CLI arguments |
| 2 | `args_sizes_get` | `i32, i32` | `i32` | `args` | query CLI argument sizes |
| 3 | `environ_get` | `i32, i32` | `i32` | `environ` | read empty environment |
| 4 | `environ_sizes_get` | `i32, i32` | `i32` | `environ` | query empty environment sizes |
| 5 | `clock_res_get` | `i32, i32` | `i32` | `clock` | query clock resolution |
| 6 | `clock_time_get` | `i32, i64, i32` | `i32` | `clock` | read monotonic or realtime clock |
| 7 | `fd_close` | `i32` | `i32` | `fd` | close open descriptor |
| 8 | `fd_fdstat_get` | `i32, i32` | `i32` | `fd` | inspect descriptor type and rights |
| 9 | `fd_filestat_get` | `i32, i32` | `i32` | `fd` | inspect file size and metadata |
| 10 | `fd_pread` | `i32, i32, i32, i64, i32` | `i32` | `fd` | read open `/fixture` file at offset without moving cursor |
| 11 | `fd_prestat_get` | `i32, i32` | `i32` | `fd` | query preopen table (fd 3 is `/fixture`) |
| 12 | `fd_prestat_dir_name` | `i32, i32, i32` | `i32` | `fd` | read preopen path (`/fixture`) |
| 13 | `fd_read` | `i32, i32, i32, i32` | `i32` | `fd` | read stdin (fd 0) or open `/fixture` file |
| 14 | `fd_readdir` | `i32, i32, i32, i64, i32` | `i32` | `fd` | list directory entries under `/fixture` |
| 15 | `fd_seek` | `i32, i64, i32, i32` | `i32` | `fd` | seek inside open `/fixture` file |
| 16 | `fd_tell` | `i32, i32` | `i32` | `fd` | read current offset of open `/fixture` file |
| 17 | `fd_write` | `i32, i32, i32, i32` | `i32` | `fd` | write stdout (fd 1) or stderr (fd 2) only |
| 18 | `path_filestat_get` | `i32, i32, i32, i32, i32` | `i32` | `path` | stat path beneath `/fixture` |
| 19 | `path_open` | `i32, i32, i32, i32, i32, i64, i64, i32, i32` | `i32` | `path` | open file or directory read-only under `/fixture` |
| 20 | `proc_exit` | `i32` | none | `proc` | terminate module with exit status |
| 21 | `random_get` | `i32, i32` | `i32` | `random` | fill buffer from bounded entropy source |
| 22 | `sched_yield` | none | `i32` | `proc` | cooperative no-op yield |

### Read-only `/fixture` enforcement

- File descriptors `0`, `1`, and `2` map to `stdin`, `stdout`, and `stderr`. File descriptor `3` is the single preopened directory `/fixture` with read-only rights when `--fixture-dir` is granted.
- `fd_write` is permitted only on fd `1` and fd `2`. Writing to fd `3` or any descriptor opened beneath `/fixture` fails with `EBADF` or `EROFS`.
- `path_open` refuses `O_CREAT`, `O_TRUNC`, any write right in `fs_rights_base` or `fs_rights_inheriting`, absolute paths, `..` traversal outside `/fixture`, and symbolic links in any component beneath `/fixture`.
- In `zero trace --wasm`, modules importing from `wasi_snapshot_preview1` are bound only to the exact allowlisted functions they declare, plus deterministic `poll_oneoff` (capped at 64 subscriptions for virtual clock timeouts and in-memory fd readiness) so standard WASI runtimes such as Go (`GOOS=wasip1 GOARCH=wasm`) trace without widening the verifier's baseline allowlist or 1 MiB module cap. For WASI reactor modules exporting `_initialize: () -> ()` (and no `_start`), `zero trace` invokes `_initialize` once after instantiation before tracing another export. `proc_exit(code)` ends execution cleanly with `status: "exited"` and an additive `wasi` summary object (`exited`, `exitCode`, `stdoutHex`, `stderrHex`, `stdoutTruncated`, `stderrTruncated`, `fixtureGranted`, `importedFunctions`). `random_get` uses host CSPRNG unless `--wasi-test-seed` is explicitly passed for deterministic tests.
- Opt-in capability grants in `zero validate-wasm`, `zero verify-wasm-leaf`, and `zero trace --wasm` (`--wasi-grant fs-write`, `--wasi-grant poll`, and `--output-dir <dir>` requiring `--wasi-grant fs-write` in `trace`):
  - `fs-write` admits `fd_filestat_set_size`, `fd_sync`, `fd_datasync`, `path_create_directory`, `path_unlink_file`, `path_remove_directory`, and `path_rename` in validation/verification (with linear-memory sub-region checks and `wasiGrants` recorded in the verification report) and preopens an isolated writable virtual `/output` directory at fd `4` (capped at 64 MiB total bytes, 256 inodes, and depth 32) in `trace`. `/fixture` (fd `3`) remains immutable read-only (`EROFS` on any mutation). When `--output-dir <dir>` is supplied, the bounded `/output` tree is exported after clean completion via descriptor-relative Linux `/proc/self/fd` `O_CREAT | O_EXCL | O_NOFOLLOW` opens (refusing symlink roots and colliding files fail-closed).
  - `poll` explicitly grants `poll_oneoff` (capped at 64 subscriptions in `trace`, verified for subscription/event/nevents memory bounds in `verify-wasm-leaf`) and records `"poll"` in `wasiGrants` / `wasi.grants`.
  - When opt-in grants are active in `trace`, the additive `wasi` summary records `outputGranted`, `outputBytesWritten`, `outputInodesCreated`, and `grants`.
- All other mutating filesystem calls (`path_symlink`, `path_link`, `fd_pwrite`, `fd_allocate`, `fd_filestat_set_times`, `fd_fdstat_set_flags`, `fd_fdstat_set_rights`, `fd_renumber`), socket calls (`sock_*`), and signal calls (`proc_raise`) remain excluded and refused at import validation; `poll_oneoff` remains refused without `--wasi-grant poll`.

## 5. Memory, safety, and resource bounds

- WebAssembly 3.0 Multi-Memory (`maxMemories = 16` on profiles, `100` unprofiled, exceeding refused as `memory-multiple-disallowed`). Per-memory identity, address type, and bounds are decoded (`memarg` bit 6 + `memidx`, `memory.size`/`grow`/`fill`/`copy`/`init`, active data `flags = 2`), validated, and verified across scalar, SIMD, atomic, bulk, and browser host callback spans (`mem_idx`). Legacy `wasm32-*` targets use unshared 32-bit linear memories (`limits.flags = 0x01`) and refuse `memory64` and shared memory (`wasm-invalid-limits`). Legacy `wasm64-*` targets require unshared 64-bit Memory64 linear memories (`limits.flags = 0x05`) and refuse 32-bit memories (`memory-address-type-mismatch`). Opt-in threads targets (`wasm32-core-threads`, `wasm32-browser-threads`, `wasm64-core-threads`, `wasm64-browser-threads`) admit bounded shared linear memory (`limits.flags = 0x03` on 32-bit, `0x07` on 64-bit; required on memory `0` when `requireShared` is set) and all 67 `0xfe` atomic opcodes with exact natural alignment (`align === log2(width)`, refused with `wasm-atomic-alignment-mismatch`). Unprofiled `zero validate-wasm` refuses `memory64`, shared memory (`0x03`/`0x07`), and `0xfe` opcodes. Unbounded shared limits (`0x02`/`0x06`), shared tables, and `table64` are always refused (`wasm-invalid-limits`). The built-in interpreter, threads ownership checker, and `zero prove` remain single-memory (`memory 0` only) and fail closed on non-zero `memIdx`.
- Every defined or imported memory must carry an explicit `max` page limit (`limits.flags = 0x01` on `wasm32-*`, `0x05` on `wasm64-*`) with `0 <= min <= max <= profile.memory.maxPages`. Unbounded memories are refused as `memory-unbounded`, and limits above the profile ceiling are refused as `memory-limit-exceeded`.
- Range tables in `project.json` and `receipt.json` follow the same schema (`zerolang-project-v1` and `zerolang-receipt-v1`) as `docs/artifact-contract.md`, parameterized by `target` and `abi`.
- `zero verify-leaf --target <id> [--profile <id>]` and `zero verify-wasm-leaf --target <id> [--profile <id>]` validate the `(target, abi)` pairing and enforce the target's slot byte cap before verification. `zero create --target <id> [--abi <id>]` validates the pairing too, then refuses a wasm32 target with `target-not-implemented` because a wasm32 project image has no whole-project verifier in this build. See section 6.

## 6. Current implementation status

This build implements:

- Target and profile definitions for `wasm32-core`, `wasm32-wasi`, `wasm32-browser`,
  `wasm64-core`, `wasm64-browser`, and the four opt-in WebAssembly Threads targets
  (`wasm32-core-threads`, `wasm32-browser-threads`, `wasm64-core-threads`, `wasm64-browser-threads`),
  plus the padded 5-byte `u32` LEB128 encoding, fixed-size function slots and `0x00` slack, the
  18-function WASI preview1 allowlist, and the import and memory policy validators.
- The WebAssembly Core, SIMD, Memory64, and Threads/Atomics (`0x03`/`0x07` shared memory and all
  67 `0xfe` opcodes with exact natural alignment) decoder and module validator, run through a
  second independent decoder with any disagreement refused. `zero validate-wasm` reports the module
  facts (including `usesSharedMemory` and `usesAtomics`) and the first refusal, including
  `--require-padded` and a target or profile (Memory64 and Threads each require an explicit target
  or profile). With opt-in `--component`, `zero validate-wasm --component` decodes and validates a
  WebAssembly Component Model binary (`00 61 73 6d 0d 00 01 00`, sections `0..11`, nested components,
  aliases, instantiation graphs, canonical lift/lower/resource definitions, imports, and exports)
  and extracts and validates every embedded core module (`zerolang-wasm-component-validate-v1`).
  Core-module commands without `--component` refuse component preambles fail-closed. `zero coverage`
  currently refuses threads targets fail-closed
  (`cov-target-unsupported`). Raw standalone `verify-wasm-leaf` (`--hex` / `--file` without a
  module header and `hex-index --scope verify-wasm-leaf`) also refuses threads profiles because
  raw bodies carry no memory/sharedness/import context.
- The static verifier for `wasm32-*`, `wasm64-*`, and module-only WebAssembly Threads
  (`zero verify-wasm-leaf --wasm`), checking the profile's instruction allowlist, bounded `i32`
  and `i64` loops, direct and indirect calls (including immutable local `funcref` tables with
  `ref.null` holes when every `call_indirect` site statically proves non-null reachability,
  failing closed with `indirect-call-null-slot` in `strictKernel` profiles or recording
  `assumptions.indirect_null_trap_possible: true` outside `strictKernel`, while preserving the
  unknown-host-writer veto), reference types, bulk `memory.init`/`data.drop` and table bulk ops
  (`table.init`, `elem.drop`, `table.copy`, `table.fill`) with dropped-segment and per-memory
  bounds tracking, extended constant expressions (`i32`/`i64` `add`/`sub`/`mul`), 32-bit and
  64-bit memory sub-regions (`read`, `read_write`, `atomic_only`), active data segments, WASI
  memory effects (`wasm32-wasi`), bounded `memory.grow` with flow-sensitive `prev != -1` page
  credit joined by `min`, overflow-free address bounds, 2-pass sound `alignMod` atomic
  alignment (`1 | 2 | 4 | 8 | 16`) + dominating alignment guards, unshared/browser/timeout `wait`
  refusals (`--worker-only`), unconditional imported-shared active-data and non-atomic `start`
  refusals, multi-buffer `(ptr_k, len_k)` pointer provenance with optional `ptr_region` sub-region
  binding and `disjoint_pairs`, and entry-only leaf ABI preconditions (defaulting to
  `grantEntryAbi = false` under threads unless `--assume-leaf-abi` and optional
  `--ptr-align 1|2|4|8|16` are passed. Threads results report `assumptions` and
  `race_freedom: "not-checked"`). Hand-authored padded-slot
  templates ship for `wasm32-core`, `wasm32-core-simd`, `wasm32-wasi`, `wasm32-browser`,
  `wasm64-core`, `wasm64-core-simd`, `wasm64-browser`, `wasm32-core-threads`,
  `wasm32-browser-threads`, `wasm64-core-threads`, and `wasm64-browser-threads`.
- The TypeScript interpreter, which steps `wasm32`, `wasm64` (Memory64), and WebAssembly Threads
  (`0x03`/`0x07` shared linear memory and all 67 `0xfe` atomic opcodes in single-thread mode,
  with exact alignment -> bounds -> sharedness trap checking, bidirectional import sharedness
  checks, deterministic wall-clock-independent virtual `wait` budgets, and a seeded shared-memory
  interference injector) with fuel, wall-clock, memory (64 MiB default, 4 GiB hard `--max-memory`
  ceiling), and call-depth limits.
  `zero trace` reports every step, the call graph, memory events, and the machine at the stop,
  and takes breakpoints, watchpoints, and a source map. Every wasm tool that maps an offset to
  a line of `--source` (`trace`, `fuzz --wasm`, and `profile --wasm`) refuses a source whose
  bytes differ from the module's at the first differing offset with `source-image-mismatch`, and
  a source longer than the module with `source-length-mismatch`, before the module runs.
- `zero fuzz --wasm` and `zero profile --wasm`, which fuzz and profile `.wasm` modules directly on
  the built-in interpreter with deterministic seeding, crash shrinking, per-function and per-opcode
  step counts, and `--source` line mapping.
- `zero test (--wasm <path> | --hex <bytes>) --threads <n1,n2,...>`, which runs a shared-memory
  WebAssembly test at each listed thread count on the cooperative scheduler and fails with
  `threads-output-mismatch` (reporting the first differing thread count and byte offset) if output
  bytes differ. This checks determinism across thread counts only and does not prove race freedom.
- Hex lab tools (`fmt`, `lint`, `lint-offsets`, `offset propose`, `pack`, `index`, `search`,
  `slice`, and scoped `lint` / `lint-offsets` /
  `validate-wasm` / `verify-wasm-leaf`) for `wasm32-*`, `wasm64-*`, and the opt-in WebAssembly
  Threads targets (`wasm32-threads`, `wasm64-threads`, `wasm{32,64}-{core,browser}-threads`),
  decoding 64-bit Memory64 limits/`memarg` offsets when targeting `wasm64-*` and `0xfe` atomic
  instructions (with exact-natural-alignment lint, non-minimal `0xfe` LEB128 advisories, and
  atomic read/write search classification) when targeting threads while refusing them under
  legacy targets (scoped `verify-wasm-leaf` stays refused for threads).
- SMT functional-correctness and side-channel proving (`zero prove --target wasm32|wasm64|wasm32-threads|wasm64-threads`),
  with 66-bit load/store/spec-load end checks, 65-bit `memory.fill` checks, 64-bit quantifier
  lowering, `wasm64-ct-v1` / `wasm64-ct-strict-v1` / `wasm32-threads-ct-v1` /
  `wasm64-threads-ct-v1` constant-time models, 64-bit `(lo, hi)` taint provenance, and
  `host_jit_erasure_unverified: true` receipts (`lowering: "wasm32-v1"`, `"wasm64-v1"`,
  `"wasm32-threads-v1"`, `"wasm64-threads-v1"`). By default (`--concurrency-model
  single-thread-atomics`), `wasm32-threads` and `wasm64-threads` proving covers **unshared
  linear-memory modules only** and refuses shared-memory modules
  (`prove-shared-memory-unsupported`). Passing `--concurrency-model interference-havoc` enables
  shared-memory full-observation trap-safety proving (`proof_scope:
  "post-instantiation-invocation"`, replacing linear memory with a fresh unconstrained array before
  every dynamic read, recursively rejecting memory reads across `requires`/`ensures`/`lets`/`folds`/
  invariants/ranking/`mem_unchanged_all`/`frame_outside`/`secrets.erase.memory` via
  `prove-shared-mem-clause-unsupported`, refusing `wait32`/`wait64` without `--blocking-context
  worker` via `prove-wait-requires-worker-context`, refusing negative/unproven wait timeouts via
  `prove-unbounded-atomic-wait`, and downgrading havoc `SAT` to `UNKNOWN` /
  `prove-havoc-inconclusive` unless interference-injector replay reproduces a concrete trap).
  Constant-time checking (`--mode side-channel`) unconditionally refuses all shared-memory modules
  (`ct-shared-memory-unsupported`).
- Opt-in WebAssembly Tail Calls (`--wasm-features tail-call`): disabled by default across every
  decoder, validator, verifier, interpreter, catalog verifier, hex tool, and prover entrypoint
  (refusing `0x12` and `0x13` with `wasm-unknown-opcode` and additive `requiredFeature: "tail-call"`
  when omitted). When `--wasm-features tail-call` is explicitly supplied, `0x12 return_call` and
  `0x13 return_call_indirect` are accepted across both independent decoders, all three validators
  (requiring exact callee-result match against the enclosing function's return types even in
  unreachable code), the static verifier, the stepping interpreter (performing O(1) in-place frame
  replacement without consuming `maxCallDepth` and forwarding host tail calls to the predecessor
  activation), hex tools, index/search/slice, trace/profile/fuzz/coverage, and catalog bundles that
  declare `"wasm_features": ["tail-call"]`. Typed function references (`0x14 call_ref` and
  `0x15 return_call_ref`) remain refused unconditionally. In the static leaf/module verifier,
  tail-call edges participate in the unified call graph (`internallyCalled`, entry ABI eligibility,
  start-function reachability, cumulative `memory.grow` accounting, and acyclicity), so verified
  modules accept acyclic sibling/handoff tail calls while refusing cyclic tail recursion and
  threaded dispatch loops (`call-cycle`) by default. When `--recursion <paramIdx>:<maxDepth>[,hi=<idx>][,max-measure=<N>][,max-work=<N>]`
  is explicitly supplied, `verify-wasm-leaf` certifies bounded recursion across direct and resolved
  indirect calls (tracking caller locals and branch guards, preserving unrelated stack values across
  `0xfc`/`0xfd`/`0xfe` opcodes via exact stack arity, supporting `hi - lo` interval measures and
  `div_u`/`shr_u` logarithmic activation bounds counting the base activation, and permitting
  branching tree recursion only under an explicit `max-work` invocation budget). Under
  `--wasm-features tail-call`, an SCC whose every intra-SCC edge is `return_call` or
  `return_call_indirect` qualifies for O(1) call-stack depth while still requiring full termination
  and entry-bound proofs; any mixed `call`/`return_call` cycle remains subject to `profile.maxCallDepth`.
  Functional proofs currently refuse tail calls with
  `prove-unmodeled-insn`, and constant-time proofs (`--mode side-channel` and `--mode full` with
  secrets) refuse tail calls with `ct-tail-call-unsupported`.
- Opt-in WebAssembly Wide Arithmetic (`--wasm-features wide-arithmetic`): disabled by default across
  every decoder, validator, verifier, interpreter, catalog verifier, hex tool, and prover entrypoint
  (refusing `0xfc 19..22` with `wasm-unknown-opcode` and additive `requiredFeature:
  "wide-arithmetic"` when omitted). When `--wasm-features wide-arithmetic` is explicitly supplied,
  `0xfc 19 i64.add128` (`[i64 i64 i64 i64] -> [i64 i64]`), `0xfc 20 i64.sub128`
  (`[i64 i64 i64 i64] -> [i64 i64]`), `0xfc 21 i64.mul_wide_s` (`[i64 i64] -> [i64 i64]`), and
  `0xfc 22 i64.mul_wide_u` (`[i64 i64] -> [i64 i64]`) are accepted across both independent decoders,
  all module and interpreter validators, the static leaf/module verifier (pure, non-trapping across
  all `wasm32-*` and `wasm64-*` profiles), the stepping interpreter, hex tools, index/search/slice,
  trace/profile/fuzz/coverage, catalog bundles declaring `"wasm_features": ["wide-arithmetic"]`,
  and the SMT prover (`zero prove`, including multi-value `ret0..retN` return
  bindings). Unassigned `0xfc` sub-opcodes (`18`, `23+`) remain refused unconditionally.

This build does not wire any wasm target into the project commands. `zero new --template wasm32-*` /
`wasm64-*`, `zero create --target wasm32-*` / `wasm64-*`, `zero write`, `zero edit`, `zero verify --project`,
and `zero test` on a project whose `target` is a wasm target refuse with exit code `1` and code
`target-not-implemented`, because publishing a revision needs a whole-project verifier and the wasm
verifier checks a module from its bytes.
