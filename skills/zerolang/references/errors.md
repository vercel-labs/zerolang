# Reading and fixing errors

Pass `--file <path>` to `verify-leaf` and `--source <path>` to `run-leaf`, `trace-leaf`, `run-elf`, and `fuzz` for line numbers. On exit `1`, inspect: `code`, `violatedInvariant`, `offset`, `bytesHex`, `source.line`, `source.authorComment`, `message`.

Example (`illegal-memory-access` when reading `[rdi+rsi]` without guarding `len == 0` and index `< len`):

```text
0000: 31 c0          ; xor eax, eax
0002: 48 85 f6       ; test rsi, rsi
0005: 74 03          ; jz done
0007: 0f b6 07       ; movzx eax, byte [rdi]
000a: c3             ; done: ret
```

## Refusal fixes

| `code` | Fix |
| --- | --- |
| `illegal-memory-access` | Guard `len == 0` (`test rsi, rsi`+`jz` or `cbz x1`), prove index `< len` on entry and back edge |
| `unaligned-memory-access` | Narrow the 2..64 B access, align pointer (`and`), or use an offset proved aligned by frame/base |
| `non-monotone-back-edge` | One induction reg updated once per iteration dominating back edge (const/reg step, shift, `udiv`, bitmask drain, or single-base pointer step), no wrap, guarded exit (`cmp`+`jb`/`b.lo` or `dec`+`jnz`) |
| `termination-mismatch` | Declare `termination.kind: "os_blocking"` when calling `os_blocking` syscall callees, or `bounded_loop` when a routine contains loops |
| `word-order` | Add `; word-order: le32` on line 1, or write memory-order bytes |
| `branch-target-mismatch` | Recompute displacement or run `zero offset propose` |
| `ruler-mismatch` | Run `zero fmt --file <path> [--target <id>]` |
| `opcode-not-allowed` | Use allowed ops, switch `--profile`, or place a catalog bundle |
| `elf-isa-note-missing` / `elf-missing-cpu-gate` | Start from `elf64-pie-avx2*` or `elf64-pie-avx512*` template |
| `cpu-feature-missing` | Check `zero host-features --json` or target a lower ISA profile |
| `stack-imbalance` | Restore callee-saved regs and `rsp`/`sp` (16 B aligned on AArch64) before every `ret` |
| `stale-base` / `receipt-untrusted` | Never hand-edit `app`/`project.json`/`receipt.json`; use `write`, `edit`, or `rollback` |
| `criteria-frozen` | Omit `--intent-file` and `--tests-file` after the first authored `write` |
| `wasm-invalid-limits` | Pass `--target wasm64-*` (Memory64) or `--target wasm{32,64}-{core,browser}-threads` (shared memory with `max`) |
| `wasm-atomic-alignment-mismatch` / `unaligned-atomic-access` | Set `align = log2(width)` and prove alignment via constant/stride/mask/guard or `--assume-leaf-abi --ptr-align <w>` |
| `browser-main-thread-wait-disallowed` / `unshared-atomic-wait` / `unbounded-atomic-wait` | Pass `--worker-only`, use shared memory, and clamp `wait32`/`wait64` timeout to `0..1000000000` ns inside a bounded atomic-load retry loop |
| `prove-shared-memory-unsupported` / `ct-shared-memory-unsupported` | Pass `--concurrency-model interference-havoc` (`--blocking-context worker` for waits) for shared trap-safety proofs; CT proofs cover unshared modules only |
| `elf-symbol-not-found` / `elf-symbol-ambiguous` / `elf-symbol-ifunc` | List exact names/VAs with `zero symbols --elf <path>` and pass `--symbol-va <va>` for duplicates |
| `elf-wx-violation` | Separate read-execute and read-write `PT_LOAD` segments |
| `memory-address-type-mismatch` | Use `flags=0x05` Memory64 limits + `i64` addresses under `wasm64-*`, or switch to `wasm32-*` |
| `memory-cap` | Reduce initial pages or pass `--max-memory <bytes>` (64 MiB default, 4 GiB hard ceiling) |

## Common mistakes

- Unknown flags exit `2` before running anything. Host commands (`run-leaf`, `trace-leaf`, `run-elf`, `fuzz`) and `trace` require space-separated `--flag value` (never `--flag=value`).
- `run-leaf --code-hex` expects space-free memory-order hex pairs, never `le32`.
- `zero fmt` rewrites `#` comments to `;`; use `; word-order: le32` for `fmt --check`.
- `run-elf` returns `stdout`/`stderr` as lowercase hex (`"3239340a"` = `"294\n"`), while `tests/public.json` uses UTF-8 strings.
- `run-elf` requires `--project <dir>` (never inferred beside the image) or `--unverified` for lab runs; passing both exits `2`.
- `verify-wasm-leaf --file`/`--hex` takes one function body; pass whole modules with `--wasm <path>`.
- x86-64 `guest-exec` runs `ET_EXEC` and zero-based static PIE `ET_DYN` (refuses non-zero-based `ET_DYN` as `elf-dynamic-base`); AArch64 emulator runs both.
- Omitting `--target` on `fmt`, `lint`, `lint-offsets`, `offset propose`, or `lsp` defaults to `linux-x86_64`.
