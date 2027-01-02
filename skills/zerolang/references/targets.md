# Native targets and starter leaves

## Target summary

| Target | Leaf ABI | Trap slack | Profiles | Runtime |
| --- | --- | --- | --- | --- |
| `linux-x86_64` (default) | `rdi`=buf, `rsi`=len (`0..4096`), `rax`=ret, callee-saved `rbx`,`rbp`,`r12`-`r15`, 128 B red zone | `0xCC` | `zerolang-leaf-v1`, `zerolang-func-v2`, `zerolang-simd-v1`, `zerolang-module-v1`, `zerolang-avx2-v1`, `zerolang-avx512-v1` | `guest-exec` (Linux x86-64) |
| `linux-aarch64` | `x0`=buf, `x1`=len (`0..4096`), `x0`=ret, callee-saved `x19`-`x30` and `v8`-`v15` (`d8`-`d15`), `sp` 16 B aligned, `x18` forbidden | `00 00 20 d4` (`brk #0`) | `zerolang-leaf-arm64-v1`, `zerolang-neon-arm64-v1` | Built-in emulator on all hosts (or Linux arm64 `guest-exec`) |

- Run `zero host-features --json` to inspect supported ISA levels (`x86-64-v1`..`x86-64-v4`, `armv8-a`) and runnable profiles. Pass `--profile <id>` to `verify-leaf`, `run-leaf`, and `trace-leaf` for extended profiles. On `linux-x86_64`, SSE2 scalar double-precision forms require `zerolang-simd-v1` (`havoc` tier, `proveExact: false`), and opt-in hardware crypto extensions (`+aes`, `+pclmul`, `+sha`) admit SSE AES-NI/PCLMULQDQ/SHA-NI from `zerolang-simd-v1` and VEX-128 `vaes*`/`vpclmulqdq` from `zerolang-avx2-v1`.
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
