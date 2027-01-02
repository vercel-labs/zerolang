---
name: zerolang
description: Write, verify, run, fuzz, and edit zerolang programs as hex bytes with the zero CLI and its 2339-bundle verified routine catalog across linux-x86_64, linux-aarch64, wasm32, wasm64, and WebAssembly Threads. Use when a task names zerolang, a zerolang project, a leaf, a range, a catalog bundle, or a zero command.
---

# zerolang

Author machine code directly as hex bytes (no compiler, assembler, or code-generating script).
**Catalog first:** before writing a reusable or nontrivial routine by hand (such as CRC/hash, JSON/HTTP/UTF-8 parsing, compression, crypto, or CLI parsing), run one `zero catalog search --q <k> --target <t> --limit 3` (or MCP `zero_catalog_search`) and reuse a match unchanged (`zero catalog place` or `zero catalog show --out <file>`). Skip searching for trivial short custom loops, and if nothing matches, write the routine immediately.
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
zero disassemble --file prog.hex [--target <id>] [--raw]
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
- **Offsets and calls:** use `zero offset propose` before length-changing edits and `zero index` or `zero observe` (alias `zero read`) for byte offsets instead of hand-counting displacements or offsets. `catalog place` prints `offset`, `summary`, `params`, `returns`, and `clobbers` directly (direct x86-64 `call rel32` = `e8 <le32>`, `rel32 = callee_offset - (caller_offset + call_insn_offset + 5)`).
- **Compact & batched:** coding-agent environments default to compact single-line JSON automatically (override with `ZERO_OUTPUT=compact|full` or `--compact`/`--no-compact`; no need to pass `--compact` on every command). Chain checks in one shell call (`verify-leaf && lint && run-leaf --file leaf.hex --case ...`).
- **Reading `.hex` (50+ lines) and binaries:** read small leaves directly, and never read a whole 50+ line `.hex` file. Known routine → `zero slice --file f.hex --routine <n> --raw` or `zero index --file f.hex --raw` for the table, unknown → `zero search --file f.hex <filter> --raw`, then `zero slice --lines a..b --raw` or bounded `read_file`. Use `--scope <routine|lines:a..b|0x..0x>` on checks. When inspecting raw bytes or ELF binaries, use `zero disassemble` (bytes → instructions), `zero symbols` (ELF64 functions), `zero infer-contract` (draft contract), and `zero coverage report|show` (coverage).
- **Comments in `.hex`:** write section headers (`; === ... ===`) that say what a block does, and omit per-instruction assembly comments. Run `zero disassemble` when you need decoded instructions from bytes.

## Hot-loop replacement

Replace one pure hot function in a C, Rust, or C-ABI host without rewriting the app: (1) profile (`perf`/`samply`) and pick an ISA with `zero host-features`, (2) author verified `.hex` (+ `--contract c.json` for extra params/output buffers), (3) run `zero verify-leaf [--target <id>] --profile <p> [--contract c.json] --file fn.hex && zero lint [--target <id>] --file fn.hex && zero run-leaf [--target <id>] --profile <p> --file fn.hex --case "<hex>=<dec>" ...` (`--target linux-aarch64` on AArch64), (4) `zero pack` to `.bin` and load `W^X` (`mmap` RW → copy → `mprotect` RX) with CPU check, scalar fallback, and `<= 4096` B chunking, (5) diff outputs on edge/large sizes and run a paired benchmark (`N× faster`, 95% CI, A/A ~`1.00×`). See [references/hot-loop.md](references/hot-loop.md) and `examples/hot-loop`.

## MCP server

If connected to `zero mcp`, prefer its 11 read-only tools (`zero_verify`, `zero_prove`, `zero_test`, `zero_lint`, `zero_offset_propose`, `zero_hex_index_search`, `zero_hex_index_slice`, `zero_coverage_report`, `zero_coverage_show`, `zero_catalog_search`, `zero_catalog_show`). See [references/mcp.md](references/mcp.md).

## Reference files

Locate with `zero skills path zerolang`; read only as needed:
`references/targets.md` (x86-64/AArch64 starters), `references/hot-loop.md` (C/Rust host `W^X` linking, chunking, paired benchmarks), `references/wasm.md` (wasm32/64/threads), `references/errors.md` (refusals/fixes), `references/projects.md` (templates/audit/rollback), `references/catalog.md` (bundles/contracts/symbols), `references/testing-and-fuzz.md` (run/trace/fuzz/coverage), `references/prove.md` (`zero prove`, `prove-all`, `spec-*`, `scaffold`, `verify-receipt`), `references/mcp.md` (`zero mcp`). Docs: https://zerolang.ai/docs
