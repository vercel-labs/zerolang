---
name: zerolang
description: Write, verify, run, fuzz, and edit zerolang programs as hex bytes with the zero CLI across linux-x86_64, linux-aarch64, wasm32, wasm64, and WebAssembly Threads. Use when a task names zerolang, a zerolang project, a leaf, a range, a catalog bundle, or a zero command.
---

# zerolang

Author machine code directly as hex bytes (no compiler, assembler, or code-generating script).
Commands print JSON (`--json` on `--version`, `--help`, `host-features`, `skills`; run `zero --help` only if a flag is unclear). Exit codes: `0` pass, `1` refusal/failure, `2` usage error on `stderr` (unknown flags exit `2` before running). Never hand-edit `app`, `project.json`, or `receipt.json`.

## Core loop

```sh
zero new demo [--template elf64-pie|elf64-pie-arm64|...]
zero create multi --range caller:4096:128 --range callee:4224:128 --leaf "31 c0 c3"
zero catalog search [--q <q>] [--target <id>] [--limit N]
zero catalog show --id <domain/name[@ver]> [--target <id>] [--hex|--out <file>]
zero catalog place --project multi (--bundle <dir> | --id <id>) --range callee
zero slice --file prog.hex (--routine <n> | --label <n> | --lines <a..b> | --range <a..b>) [--raw]
zero search --file prog.hex (--label <n> | --query <t> | --mnemonic <op> | --bytes <hex> | --reg <r> | --syscall <n>) [--context N] [--raw]
zero index --file prog.hex [--target <id>] [--limit <n>] [--raw]
zero verify-leaf [--target <id>] [--profile <id>] --file leaf.hex [--scope <spec>] && zero lint [--target <id>] --file leaf.hex [--scope <spec>]
zero fmt [--target <id>] --file leaf.hex [--check|--fix-sizes]
zero lint-offsets [--target <id>] --file prog.hex [--scope <spec>]
zero offset propose (--project demo --range leaf_main | --file prog.hex) --at <off> --expected "<hex>" --new "<hex>"
zero write --project demo --range leaf_main --leaf-file leaf.hex [--intent-file intent.md --tests-file tests.json]
zero edit --project demo --range leaf_main --offset <n> --expected "<hex>" --new "<hex>"
zero verify --project demo && zero test --project demo && zero receipt --project demo
zero run-leaf [--target <id>] [--profile <id>] (--file leaf.hex | --code-hex "<hex>") (--stdin-hex "616263" | --case "=0" --case "616263=294" | --cases tests.json)
zero run-elf --elf demo/app --project demo --stdin-hex "616263"
zero pack --file prog.hex --out prog [--executable]
```

- **Leaf ABIs:** `linux-x86_64` (`zerolang-leaf-v1`) `(rdi=buf, rsi=len 0..4096) -> rax`; `linux-aarch64` (`zerolang-leaf-arm64-v1`) `(x0=buf, x1=len 0..4096) -> x0` (`; word-order: le32` on line 1 or memory-order; `run-leaf --code-hex` is space-free memory-order).
- **Projects:** `tests/public.json` = `{"cases":[{"name":"t","stdin_hex":"616263","stdout":"294\n","exit":0}]}`. On `zero new --template`, criteria freeze after the first authored `write` (omit `--intent-file`/`--tests-file` later). On `zero create`, criteria freeze at creation time and `--tests-file` runs immediately against `--leaf` — for multi-range composition with placeholder `--leaf "31 c0 c3"`, omit `--tests-file`, call `catalog place`, then `write` the caller. Batch `write && verify && test && receipt` in one shell call and stop once all pass.
- **Placed x86-64 calls:** `catalog place` prints `offset`, `summary`, `params`, `returns`, `clobbers` (skip extra `contract.json` reads); `call rel32` = `e8 <le32>`, `rel32 = callee_offset - (caller_offset + call_insn_offset + 5)`.
- **Compact & batched:** coding-agent environments default to compact single-line JSON automatically (override with `ZERO_OUTPUT=compact|full` or `--compact`/`--no-compact`; no need to pass `--compact` on every command). Chain checks in one shell call (`verify-leaf && lint && run-leaf --file leaf.hex --case ...`).
- **Reading `.hex` (50+ lines):** never read a whole `.hex` file. Known routine → `zero slice --file f.hex --routine <n> --raw` or `zero index --file f.hex --raw` (`start-end bytes name`) for the table; unknown → `zero search --file f.hex <filter> --raw`, then `zero slice --lines a..b --raw` or bounded `read_file(start_line, line_count)`. Use `--scope <routine|lines:a..b|0x..0x>` on check commands (the full check still runs); read small leaves directly.

## Hot-loop replacement (C, Rust, or any C-ABI host)

Replace one pure hot loop in an existing project without rewriting the host. Keep the original function as both test oracle and non-SIMD fallback. Reference implementation in the zerolang repo: `examples/hot-loop` (`hosts/c/adler32.c`, `hosts/rust/adler32.rs`, `run.sh`).

1. **Profile:** find one pure leaf candidate (`(ptr, len) -> u64/u32`, no allocs/syscalls) with your host profiler (`perf record -g` / `perf report`, `samply`). Run `zero host-features` to pick an ISA profile (`zerolang-avx2-v1`, `zerolang-simd-v1`, `zerolang-neon-arm64-v1`).
2. **Author + contract:** write `intent.md` and author `.hex` bytes directly (no compiler/assembler; end AVX2 routines with `vzeroupper` + `ret`). Default leaf ABI is `(rdi=buf, rsi=len 0..4096) -> rax` (`x0, x1 -> x0` on AArch64; 32-bit `eax` return zero-extends `rax`). For extra params or output buffers, add a `zerolang-contract-v2` file and pass `--contract contract.json` (`references/catalog.md`).
3. **Verify + guest test:** run `zero verify-leaf --profile <p> [--contract c.json] --file fn.hex && zero lint --file fn.hex && zero run-leaf --profile <p> --file fn.hex --case "<stdin_hex>=<dec>" ...` (repeatable `--case`, mapping raw input hex to decimal return value).
4. **Pack + link (`W^X`):** `zero pack --file fn.hex --out fn.bin` (never commit `.bin`). In C/Rust, check CPU features at startup (`__builtin_cpu_supports("avx2")` / `is_x86_feature_detected!("avx2")`), read or embed `fn.bin` bytes, map `PROT_READ|PROT_WRITE` with `mmap`, copy the bytes, switch to `PROT_READ|PROT_EXEC` with `mprotect` (never RWX), cast to an `extern "C"` function pointer, and `munmap` on teardown. Keep every call inside the verified `0..4096` byte input bound: chunk buffers `> 4096` B in the host and combine chunk results.
5. **Diff + paired benchmark:** diff host vs zerolang across edge sizes (`0, 1, 31, 32, 33, 4095, 4096, 4097`, multi-MiB) against a reference oracle. Benchmark optimized release builds (`-O3` / `rustc -O`) with warm-up, `volatile`/`black_box`, checksum verification every run, an A/A control (~`1.00×`), and 30 randomized interleaved fresh-process pairs; report geometric-mean `N× faster` with 95% CI. See [references/hot-loop.md](references/hot-loop.md).

## MCP server

If connected to `zero mcp`, prefer its read-only tools (`zero_verify`, `zero_prove`, `zero_test`, `zero_lint`, `zero_offset_propose`, `zero_hex_index_search`, `zero_hex_index_slice`, `zero_catalog_search`, `zero_catalog_show`). See [references/mcp.md](references/mcp.md).

## Reference files

Locate with `zero skills path zerolang`; read only as needed:
`references/targets.md` (x86-64/AArch64 starters), `references/hot-loop.md` (C/Rust host `W^X` linking, chunking, paired benchmarks), `references/wasm.md` (wasm32/64/threads), `references/errors.md` (refusals/fixes), `references/projects.md` (templates/audit/rollback), `references/catalog.md` (bundles/contracts/symbols), `references/testing-and-fuzz.md` (run/trace/fuzz/coverage), `references/prove.md` (`--experimental=prove`), `references/mcp.md` (`zero mcp`). Docs: https://zerolang.ai/docs
