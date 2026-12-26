# Native targets and starter leaves

## Target summary

| Target | Leaf ABI | Trap slack | Profiles | Runtime |
| --- | --- | --- | --- | --- |
| `linux-x86_64` (default) | `rdi`=buf, `rsi`=len (`0..4096`), `rax`=ret, callee-saved `rbx`,`rbp`,`r12`-`r15`, 128 B red zone | `0xCC` | `zerolang-leaf-v1`, `zerolang-func-v2`, `zerolang-simd-v1`, `zerolang-module-v1`, `zerolang-avx2-v1`, `zerolang-avx512-v1` | `guest-exec` (Linux x86-64) |
| `linux-aarch64` | `x0`=buf, `x1`=len (`0..4096`), `x0`=ret, callee-saved `x19`-`x30` and `v8`-`v15` (`d8`-`d15`), `sp` 16 B aligned, `x18` forbidden | `00 00 20 d4` (`brk #0`) | `zerolang-leaf-arm64-v1`, `zerolang-neon-arm64-v1` | Built-in emulator on all hosts (or Linux arm64 `guest-exec`) |

- Run `zero host-features --json` to inspect supported ISA levels (`x86-64-v1`..`x86-64-v4`, `armv8-a`) and runnable profiles. Pass `--profile <id>` to `verify-leaf`, `run-leaf`, and `trace-leaf` for extended profiles. On `linux-x86_64`, SSE2 scalar double-precision forms require `zerolang-simd-v1` (`havoc` tier, `proveExact: false`).
- For `linux-aarch64`, pass `--target linux-aarch64` to `verify-leaf`, `infer-contract`, `run-leaf`, `trace-leaf`, `fmt`, `lint`, `lint-offsets`, `offset propose`, and `lsp`.
- For WebAssembly targets (`wasm32-*`, `wasm64-*`, `wasm*-threads`), see [wasm.md](wasm.md).

## Linux x86-64 starter (25 B byte-sum leaf)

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

## Linux AArch64 starter (40 B byte-sum leaf)

Use `; word-order: le32` on line 1 for canonical 32-bit A64 words (passes `fmt --check`). `run-leaf --code-hex` always expects space-free memory-order hex pairs.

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

## AArch64 hot-loop notes

### PRFM prefetching across page boundaries

Hardware stream prefetchers stop at virtual page boundaries (`4 KiB` on standard Linux `aarch64`, `16 KiB` on macOS Apple Silicon) because physical pages are not guaranteed contiguous. In 2D or strided kernels whose row stride exceeds one page, the hardware stream resets on every row.

- Prefetch **N rows ahead** (`2`–`8` rows depending on per-row work and memory latency). For multi-row offsets past `32,760` bytes or runtime-variable strides, use register-offset `prfm pldl1keep, [base, xoff]` (`f8a06800 | (rm << 16) | (rn << 5)` with `xoff = N * stride` computed once before the loop) or advance a rolling prefetch pointer `pf += stride` and issue `prfm pldl1keep, [pf]` (`f9800000 | (rn << 5)`). The unsigned-immediate form `prfm pldl1keep, [base, #imm]` (`f9800000 | (((imm >> 3) & 0xfff) << 10) | (rn << 5)`) only encodes 8-byte-aligned constants in `0..32,760` bytes (`imm12 * 8`). Keep `N` small enough not to evict lines the current row still uses.
- **Measured example (Apple M1, 16 KiB pages, 128 MiB buffer, 15 paired trials with cache flush):** reading 32 B per row with a `20,544 B` stride (crossing a 16 KiB page every row) dropped from `15.00 ns/row` without prefetch to `13.32 ns/row` with `prfm pldl1keep` 4 rows ahead (`1.13× faster`) and `12.55 ns/row` at 8 rows ahead (`1.20× faster`). At a `4,160 B` stride (past 4 KiB), 8 rows ahead moved `8.00 ns/row` to `7.00 ns/row` (`1.14× faster`). Gains depend on the target CPU, page size, and compute-to-memory ratio; measure `N = 0, 2, 4, 8` on the target host.
- **Verifier status:** `zero verify-leaf` does not yet admit `prfm` under `zerolang-leaf-arm64-v1` or `zerolang-neon-arm64-v1`. Use `prfm` in raw `zero pack` / host-loaded AArch64 routines, or omit it when targeting `verify-leaf`.

### Code alignment sensitivity

- Pad before hot loop heads with `nop` (`1f 20 03 d5`, LE32 `d503201f`) so loop headers land on a 16-byte (or 32/64-byte) boundary and stay fixed when cold code above changes. `zero lint --target linux-aarch64` flags backward branch targets off 16-byte boundaries with a `loop-alignment` advisory.
- Sensitivity varies by microarchitecture and bottleneck. On an Apple M1 (8-wide decoupled front-end), shifting a 6-instruction ALU loop across offsets `+0, +16, +24, +44, +52, +60` (mod 64, 60M iters, 15-trial medians) stayed within `0.313`–`0.317 ns/iter` (~1%), while narrower or fetch-bound AArch64 cores can swing noticeably when an unrelated edit shifts a loop across a fetch line.
- Pin loop-head alignment and measure paired runs across builds (including an A/A control) before attributing a small delta to an algorithmic change.
