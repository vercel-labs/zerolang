# Reading and fixing errors

Pass `--file <path>` to `verify-leaf` and `--source <path>` to `run-leaf`, `trace-leaf`, `run-elf`,
and `fuzz` so errors include line numbers.

## Refusal fields

On exit `1`, inspect: `code`, `violatedInvariant`, `offset`, `bytesHex`, `source.line`,
`source.authorComment`, and `message`.

Example refusal for an unguarded out-of-bounds read:

```text
0000: 31 c0          ; xor eax, eax
0002: 0f b6 04 37    ; read_oob: movzx eax, byte [rdi+rsi]
0006: c3             ; ret
```

```json
{
  "ok": false,
  "code": "illegal-memory-access",
  "message": "this access can reach 4097 bytes into a region bounded at 4096",
  "offset": 2,
  "bytesHex": "0f b6 04 37",
  "violatedInvariant": "memory access",
  "source": { "line": 2, "label": "read_oob", "authorComment": "movzx eax, byte [rdi+rsi]" }
}
```

Fix by guarding `len == 0` and reading strictly below `len`:

```text
0000: 31 c0          ; xor eax, eax
0002: 48 85 f6       ; test rsi, rsi
0005: 74 03          ; jz done
0007: 0f b6 07       ; movzx eax, byte [rdi]
000a: c3             ; done: ret
```

## Refusal fixes

| `code` | Cause | Fix |
| --- | --- | --- |
| `illegal-memory-access` | Access not proven inside `buf[0..len-1]` or stack frame | Guard `len == 0` (`test rsi, rsi` + `jz` or `cbz x1`), prove index `< len` on entry and back edge |
| `unaligned-memory-access` | A 2 to 64-byte access whose alignment is not proved for the stack, the constant segment, or a pointer region | Narrow the access, align the base (`and` the pointer), or reach the data at an offset the frame residue or region base proves |
| `non-monotone-back-edge` | Loop termination unproven | One induction reg updated once per iteration dominating back edge, constant step, no wrap, guarded exit (`cmp` + `jb`/`b.lo` or `dec` + `jnz`) |
| `word-order` | AArch64 words written MSB-first without declaration | Add `; word-order: le32` on line 1, or write memory-order bytes |
| `branch-target-mismatch` | Branch bytes disagree with `; label:` or offset comment | Recompute displacement or run `zero offset propose` |
| `ruler-mismatch` | Line prefix (`0008:`) disagrees with byte offset | Run `zero fmt --file <path> [--target <id>]` |
| `opcode-not-allowed` | Instruction outside active profile (`syscall`/`svc`, `x18`, SIMD in scalar leaf, indirect jump) | Use allowed ops, switch `--profile`, or place a catalog bundle |
| `elf-isa-note-missing` / `elf-missing-cpu-gate` | ELF uses `x86-64-v2`, `x86-64-v3`, or `x86-64-v4` instructions without the matching `GNU_PROPERTY` bit or pinned CPUID/XGETBV envelope | Start from `elf64-pie-avx2`, `elf64-pie-avx2-cet`, `elf64-pie-avx512`, or `elf64-pie-avx512-cet` |
| `cpu-feature-missing` | Host CPU lacks an ISA feature required by the verified routine | Check `zero host-features --json` or target a lower ISA profile |
| `stack-imbalance` | Unbalanced `rsp`/`sp`, unaligned AArch64 `sp`, or clobbered callee-saved reg | Restore callee-saved regs and `rsp`/`sp` before every `ret` |
| `stale-base` / `receipt-untrusted` | Project file edited by hand | Use `zero write`, `zero edit`, or `zero rollback` |
| `criteria-frozen` | `--intent-file` or `--tests-file` passed after first authored `write` | Omit criteria flags on subsequent writes |
| `wasm-invalid-limits` | Unprofiled `validate-wasm` (or a legacy target) saw Memory64 `0x05` or shared `0x03`/`0x07` limits, or unsupported `table64`/shared table limits | Pass `--target wasm64-*` for Memory64 or `--target wasm{32,64}-{core,browser}-threads` for shared memory (`max` required) |
| `wasm-atomic-alignment-mismatch` / `unaligned-atomic-access` | `0xfe` atomic instruction has non-natural `memarg.align` or statically unproven runtime alignment | Set `align = log2(width)` and prove address alignment via constant/stride/mask/guard or `--assume-leaf-abi --ptr-align <w>` |
| `browser-main-thread-wait-disallowed` / `unshared-atomic-wait` / `unbounded-atomic-wait` | `memory.atomic.wait32`/`wait64` on browser target without declaring the module worker-only, on unshared memory, or with negative/unproven timeout | Declare the module worker-only with `--worker-only` (blocking waits trap on the browser main thread), use shared memory, and wait with a finite timeout (`<= 1000000000` ns) inside a bounded loop that re-checks the condition with an atomic load (see `catalog/wasm/bounded_wait32@0.0.0`) |
| `prove-shared-memory-unsupported` / `ct-shared-memory-unsupported` | Shared linear memory module passed to default `single-thread-atomics` proving or `--mode side-channel` | For shared-memory trap-safety proofs, pass `--concurrency-model interference-havoc` (no memory-reading spec clauses, `--blocking-context worker` for `wait32`/`wait64`). Constant-time proofs cover unshared modules only |
| `elf-symbol-not-found` / `elf-symbol-ambiguous` / `elf-symbol-ifunc` | `--elf --symbol` name missing, duplicated without `--symbol-va`, or an `STT_GNU_IFUNC` resolver | List exact names and VAs with `zero symbols --elf <path>` and pass `--symbol-va <va>` for duplicates |
| `elf-wx-violation` | An ELF64 `PT_LOAD` segment is both writable and executable | Use separate read-execute and read-write `PT_LOAD` segments |
| `memory-address-type-mismatch` | A `memory32` module (`flags=0x01`) was checked under `--target wasm64-*` | Use `flags=0x05` Memory64 limits and `i64` addresses, or switch to `--target wasm32-*` |
| `memory-cap` | Module initial memory exceeds interpreter `--max-memory` (64 MiB default, 4 GiB hard ceiling) | Reduce initial pages or pass `--max-memory <bytes>` up to `4294967296` |

## Common mistakes

- Every command refuses flags it does not read and exits `2` before running anything. Check `zero --help` when a flag is rejected.
- Host commands (`run-leaf`, `trace-leaf`, `run-elf`, `fuzz`) and `trace` reject `--flag=value`. Use space-separated `--flag value`.
- `run-leaf --code-hex` expects memory-order hex pairs with no spaces, never `le32` word order.
- `parseHexInput` accepts `#` comments, but `zero fmt` rewrites `#` to `;`. Use `; word-order: le32` for `fmt --check`.
- `run-elf` returns `stdout` and `stderr` as lowercase hex (`"3239340a"` = `"294\n"`), while `tests/public.json` uses UTF-8 strings.
- `run-elf` verifies the image against the project `--project <dir>` names, and the project is never read from beside the image. A run without `--project` is refused as `no-project` with status 2. `--unverified` runs a hand-written image with no project, and `--project` with `--unverified` is a usage error.
- `verify-wasm-leaf --file` / `--hex` takes one function body, not a module. Pass whole modules with `--wasm <path>`.
- x86-64 `guest-exec` runs `ET_EXEC` and zero-based static PIE `ET_DYN` images, and refuses non-zero-based `ET_DYN` with `elf-dynamic-base`. The AArch64 emulator runs both `ET_EXEC` and `ET_DYN`.
- Forgetting `--target` on `fmt`, `lint`, `lint-offsets`, `offset propose`, or `lsp` decodes as `linux-x86_64` (`lsp` accepts `linux-x86_64` and `linux-aarch64` only).
