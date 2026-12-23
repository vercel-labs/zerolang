# Targets and examples

## Target summary

| Target | Leaf ABI | Trap slack | Profiles | Runtime |
| --- | --- | --- | --- | --- |
| `linux-x86_64` (default) | `rdi`=buf, `rsi`=len (`0..4096`), `rax`=ret, callee-saved `rbx`,`rbp`,`r12`-`r15`, 128 B red zone | `0xCC` | `zerolang-leaf-v1`, `zerolang-func-v2`, `zerolang-simd-v1`, `zerolang-module-v1`, `zerolang-avx2-v1`, `zerolang-avx512-v1` | `guest-exec` (Linux x86-64) |
| `linux-aarch64` | `x0`=buf, `x1`=len (`0..4096`), `x0`=ret, callee-saved `x19`-`x30` and `v8`-`v15` (`d8`-`d15`), `sp` 16 B aligned, `x18` forbidden | `00 00 20 d4` (`brk #0`) | `zerolang-leaf-arm64-v1`, `zerolang-neon-arm64-v1` | Built-in emulator on all hosts (or Linux arm64 `guest-exec`) |
| `wasm32-core`, `wasm32-wasi`, `wasm32-browser` | Exported wasm functions, explicit memory `max` (`flags=0x01`) | `0x00` (`unreachable`) | `zerolang-wasm32-leaf-v1`, `zerolang-wasm32-simd-v1`, `zerolang-wasm32-wasi-v1`, `zerolang-wasm32-browser-v1` | Built-in interpreter on all hosts |
| `wasm64-core`, `wasm64-browser` | Memory64 (`i64` linear memory, explicit `max`, `flags=0x05`, ceiling up to 4 GiB) | `0x00` (`unreachable`) | `zerolang-wasm64-leaf-v1`, `zerolang-wasm64-simd-v1`, `zerolang-wasm64-browser-v1` | Built-in interpreter on all hosts (64 MiB default, 4 GiB hard `--max-memory` cap) |
| `wasm32-core-threads`, `wasm32-browser-threads`, `wasm64-core-threads`, `wasm64-browser-threads` | Shared memory (`0x03`/`0x07`, explicit `max`, opt-in on `*-core-threads` and required on `*-browser-threads`) + all 67 `0xfe` atomics, module-only `verify-wasm-leaf --wasm` (`grantEntryAbi = false` default, opt-in `--assume-leaf-abi`, `--ptr-align`, `--worker-only`, `race_freedom: "not-checked"`) | `0x00` (`unreachable`) | `zerolang-wasm32-threads-v1`, `zerolang-wasm32-browser-threads-v1`, `zerolang-wasm64-threads-v1`, `zerolang-wasm64-browser-threads-v1` | Built-in interpreter (single-thread `0xfe`, virtual `wait` budget, seeded interference injector, cooperative multi-thread scheduler with `--workers` / `--thread-plan` and `--detect-races`) |

- Run `zero host-features --json` to inspect the host's supported ISA levels (`x86-64-v1` through
  `x86-64-v4`, or `armv8-a`) and whether each profile can verify and run on this machine. All
  shipped profiles (including `zerolang-avx2-v1`, `zerolang-avx512-v1`, and `zerolang-neon-arm64-v1`)
  have `full` scope for verification, projects, ELF images, and proving. Pass `--profile <id>` to
  `verify-leaf`, `run-leaf`, and `trace-leaf` whenever a leaf uses an extended profile. On
  `linux-x86_64`, SSE2 scalar double-precision forms decode cleanly, are refused under
  `zerolang-leaf-v1` with `requiredProfile: "zerolang-simd-v1"`, and are admitted under
  `zerolang-simd-v1` at the `havoc` lifting tier (`proveExact: false`).
- For `linux-aarch64`, pass `--target linux-aarch64` to `verify-leaf`, `infer-contract`, `run-leaf`,
  `trace-leaf`, `fmt`, `lint`, `lint-offsets`, `offset propose`, and `lsp`.
- For `wasm32-*` (`wasm32-core`, `wasm32-wasi`, `wasm32-browser`), `wasm64-*` (`wasm64-core`,
  `wasm64-browser`), and `wasm{32,64}-{core,browser}-threads`, pass `--target <id>` to hex tools
  (`fmt`, `lint`, `lint-offsets`, `offset propose`) and WebAssembly checks (`validate-wasm`,
  `verify-wasm-leaf`), and execute modules with `trace`, `fuzz --wasm`, and `profile --wasm`.
  Unprofiled `validate-wasm` refuses Memory64 and shared memories (`wasm-invalid-limits`), so pass
  an explicit `--target` or `--profile`. On threads targets, `verify-wasm-leaf` requires `--wasm`
  (raw `--hex` / `--file` bodies are refused as `target-not-implemented`). Under
  `--experimental=prove`, `wasm32-threads` and `wasm64-threads` default to `--concurrency-model
  single-thread-atomics` (unshared linear memory only, refusing shared memory as
  `prove-shared-memory-unsupported`), and opt-in `--concurrency-model interference-havoc` proves
  shared-memory trap-safety only (constant-time checking always refuses shared memory as
  `ct-shared-memory-unsupported`). `wasm64-wasi`, `wasi-threads`, `table64`, shared tables,
  multi-memory, `memory.grow` on `wasm64-*`, and `zero coverage` on threads targets are refused.
  `infer-contract`, `run-leaf`, `trace-leaf`, and `lsp` are native-only (`linux-x86_64` and
  `linux-aarch64`).
- Bounded waits on WebAssembly Threads: never pass a negative (infinite) timeout to
  `memory.atomic.wait32` or `memory.atomic.wait64`. Clamp the timeout to a finite non-negative
  value (`<= 1000000000` ns), re-check the shared-memory condition with `i32.atomic.load` or
  `i64.atomic.load` in a bounded retry loop after every wait (handling spurious wakes and
  timeouts), and declare browser-threads modules worker-only with `--worker-only` (and
  `--blocking-context worker` under `prove --concurrency-model interference-havoc`). See
  `catalog/wasm/bounded_wait32@0.0.0`.

## Linux x86-64 example (25 B byte-sum leaf)

```text
0000: 31 c0          ; xor eax, eax
0002: 48 85 f6       ; test rsi, rsi
0005: 74 11          ; jz done
0007: 31 d2          ; xor edx, edx
0009: 0f b6 0c 17    ; loop: movzx ecx, byte [rdi+rdx]
000d: 48 01 c8       ; add rax, rcx
0010: 48 ff c2       ; inc rdx
0013: 48 39 f2       ; cmp rdx, rsi
0016: 72 f1          ; jb loop
0018: c3             ; done: ret
```

```sh
zero verify-leaf --file sum_x64.hex
zero run-leaf --code-hex 31c04885f6741131d20fb60c174801c848ffc24839f272f1c3 --stdin-hex 616263
```

## Linux AArch64 example (40 B byte-sum leaf)

Use `; word-order: le32` on line 1 to write 32-bit A64 words canonically (passes `fmt --check`).
`run-leaf --code-hex` always takes raw memory-order hex pairs with no spaces.

```text
; word-order: le32
0000: aa0003e3 ; mov x3, x0
0004: d2800000 ; mov x0, #0
0008: b40000e1 ; cbz x1, done
000c: d2800002 ; mov x2, #0
0010: 38626864 ; loop: ldrb w4, [x3, x2]
0014: 8b040000 ; add x0, x0, x4
0018: 91000442 ; add x2, x2, #1
001c: eb01005f ; cmp x2, x1
0020: 54ffff83 ; b.lo loop
0024: d65f03c0 ; done: ret
```

```sh
zero verify-leaf --target linux-aarch64 --file sum_arm64.hex
zero fmt --target linux-aarch64 --file sum_arm64.hex --check
zero lint --target linux-aarch64 --file sum_arm64.hex
zero run-leaf --target linux-aarch64 \
  --code-hex e30300aa000080d2e10000b4020080d2646862380000048b420400915f0001eb83ffff54c0035fd6 \
  --stdin-hex 616263
```

## WebAssembly example (47 B `add(i32, i32) -> i32`)

```text
0000: 00 61 73 6d           ; magic \0asm
0004: 01 00 00 00           ; version 1
0008: 01 07                 ; type section
000a: 01 60 02 7f 7f 01 7f  ; (i32, i32) -> i32
0011: 03 02                 ; function section
0013: 01 00                 ; func 0 -> type 0
0015: 05 04                 ; memory section
0017: 01 01 01 01           ; 1 memory, min 1, max 1
001b: 07 07                 ; export section
001d: 01 03 61 64 64 00 00  ; export "add" -> func 0
0024: 0a 09                 ; code section
0026: 01 07                 ; 1 body, 7 bytes
0028: 00 20 00 20 01 6a 0b  ; 0 locals, local.get 0, local.get 1, i32.add, end
```

```sh
zero fmt --target wasm32-core --file add.hex --check
zero lint --target wasm32-core --file add.hex
zero pack --file add.hex --out add.wasm
zero validate-wasm --wasm add.wasm --target wasm32-core
zero verify-wasm-leaf --wasm add.wasm --target wasm32-core
zero trace --wasm add.wasm --invoke add --arg i32:2 --arg i32:40
```

## WebAssembly Memory64 example (47 B `add(i64, i64) -> i64`)

```text
0000: 00 61 73 6d           ; magic \0asm
0004: 01 00 00 00           ; version 1
0008: 01 07                 ; type section
000a: 01 60 02 7e 7e 01 7e  ; (i64, i64) -> i64
0011: 03 02                 ; function section
0013: 01 00                 ; func 0 -> type 0
0015: 05 04                 ; memory section
0017: 01 05 01 01           ; 1 memory64, min 1, max 1
001b: 07 07                 ; export section
001d: 01 03 61 64 64 00 00  ; export "add" -> func 0
0024: 0a 09                 ; code section
0026: 01 07                 ; 1 body, 7 bytes
0028: 00 20 00 20 01 7c 0b  ; 0 locals, local.get 0, local.get 1, i64.add, end
```

```sh
zero fmt --target wasm64-core --file add64.hex --check
zero lint --target wasm64-core --file add64.hex
zero pack --file add64.hex --out add64.wasm
zero validate-wasm --wasm add64.wasm --target wasm64-core
zero verify-wasm-leaf --wasm add64.wasm --target wasm64-core
zero trace --wasm add64.wasm --invoke add --arg i64:2 --arg i64:40
```

Project commands (`new`, `create`, `edit`, `write`, `verify --project`, `test`) do not take `wasm32-*` or `wasm64-*` targets.
