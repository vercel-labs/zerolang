---
name: zerolang
description: Write, verify, run, fuzz, and edit zerolang programs as hex bytes with the zero CLI across linux-x86_64, linux-aarch64, wasm32, wasm64, and WebAssembly Threads. Use when a task names zerolang, a zerolang project, a leaf, a range, a catalog bundle, or a zero command.
---

# zerolang

Author machine code directly as hex bytes (no compiler, assembler, or code-generating script).
Commands print JSON (`--json` on `--version`, `--help`, `host-features`, `skills`). Exit codes: `0` pass, `1` refusal/failure, `2` usage error on `stderr` (unknown flags exit `2` before running). Never hand-edit `app`, `project.json`, or `receipt.json`.

## Core loop

```sh
zero --version --json && zero --help
zero new demo [--template elf64-pie|elf64-pie-arm64|...] --compact
zero create multi --range caller:4096:128 --range callee:4224:128 --leaf "31 c0 c3" [--intent-file f --tests-file t] --compact
zero catalog search [--q <q>] [--target <id>] [--limit N] --compact
zero catalog show --id <domain/name[@ver]> [--target <id>] [--hex] --compact
zero catalog place --project multi --bundle <dir> --range callee
zero slice --file prog.hex (--routine <n> | --label <n> | --lines <a..b> | --range <a..b>) [--raw]
zero search --file prog.hex (--label <n> | --query <t> | --mnemonic <op> | --bytes <hex> | --reg <r> | --syscall <n>) [--context N] [--raw]
zero index --file prog.hex [--target <id>] [--limit <n>] [--raw]
zero verify-leaf [--target <id>] [--profile <id>] --file leaf.hex [--scope <spec>] --compact && zero lint [--target <id>] --file leaf.hex [--scope <spec>] --compact
zero fmt [--target <id>] --file leaf.hex [--check|--fix-sizes]
zero lint-offsets [--target <id>] --file prog.hex [--scope <spec>] --compact
zero offset propose (--project demo --range leaf_main | --file prog.hex) --at <off> --expected "<hex>" --new "<hex>"
zero write --project demo --range leaf_main --leaf-file leaf.hex [--intent-file intent.md --tests-file tests.json] --compact
zero edit --project demo --range leaf_main --offset <n> --expected "<hex>" --new "<hex>" --compact
zero verify --project demo --compact && zero test --project demo --compact && zero receipt --project demo --compact
zero run-leaf [--target <id>] [--profile <id>] (--file leaf.hex | --code-hex "<hex>") (--stdin-hex "616263" | --case "=0" --case "616263=294" | --cases tests.json) --compact
zero run-elf --elf demo/app --project demo --stdin-hex "616263" --compact
zero pack --file prog.hex --out prog [--executable]
```

- **Leaf ABIs:** `linux-x86_64` (`zerolang-leaf-v1`) `(rdi=buf, rsi=len 0..4096) -> rax`; `linux-aarch64` (`zerolang-leaf-arm64-v1`) `(x0=buf, x1=len 0..4096) -> x0` (`; word-order: le32` on line 1 or memory-order; `run-leaf --code-hex` is space-free memory-order).
- **Projects:** `tests/public.json` = `{"cases":[{"name":"t","stdin_hex":"616263","stdout":"294\n","exit":0}]}`. Criteria freeze immediately on `zero create` (pass `--intent-file`/`--tests-file` to `zero create`, or omit them on `write`) and after the first authored `write` on `zero new --template`. Batch `write && verify && test && receipt` with `--compact` in one shell call.
- **Placed x86-64 calls:** `call rel32` (`e8 <le32>`), `rel32 = callee_offset - (caller_offset + call_insn_offset + 5)`.
- **Compact & batched:** pass `--compact` to `new`, `create`, `write`, `edit`, `verify`, `test`, `receipt`, `verify-leaf`, `run-leaf`, `run-elf`, `lint`, `lint-offsets`, `observe`, `catalog search`, and `catalog show`, and chain checks in one shell call (`verify-leaf --compact && lint --compact && run-leaf --file leaf.hex --case ... --compact`).
- **Reading `.hex` (50+ lines):** never read a whole `.hex` file. Known routine → `zero slice --file f.hex --routine <n> --raw` or `zero index --file f.hex --raw` (`start-end bytes name`) for the table; unknown → `zero search --file f.hex <filter> --raw`, then `zero slice --lines a..b --raw` or bounded `read_file(start_line, line_count)`. Use `--scope <routine|lines:a..b|0x..0x>` on check commands (the full check still runs); read small leaves directly.

## MCP server

If connected to `zero mcp`, prefer its 7 read-only tools (`zero_verify`, `zero_prove`, `zero_test`, `zero_lint`, `zero_offset_propose`, `zero_hex_index_search`, `zero_hex_index_slice`). See [references/mcp.md](references/mcp.md).

## Reference files

Locate with `zero skills path zerolang`; read only as needed:
`references/targets.md` (x86-64/AArch64 starters), `references/wasm.md` (wasm32/64/threads), `references/errors.md` (refusals/fixes), `references/projects.md` (templates/audit/rollback), `references/catalog.md` (bundles/contracts/symbols), `references/testing-and-fuzz.md` (run/trace/fuzz/coverage), `references/prove.md` (`--experimental=prove`), `references/mcp.md` (`zero mcp`). Docs: https://zerolang.ai/docs
