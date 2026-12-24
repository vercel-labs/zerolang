---
name: zerolang
description: Write, verify, run, fuzz, and edit zerolang programs as hex bytes with the zero CLI across linux-x86_64, linux-aarch64, wasm32, wasm64, and WebAssembly Threads. Use when a task names zerolang, a zerolang project, a leaf, a range, a catalog bundle, or a zero command.
---

# zerolang

Author machine code directly as hex bytes with no compiler, assembler, or code-generating script.
Commands print JSON (pass `--json` to `--version`, `--help`, `host-features`, and `skills`). Exit
codes: `0` pass, `1` refusal or failure, `2` usage error on `stderr`.
Never hand-edit `app`, `project.json`, or `receipt.json`.

## Core loop

```sh
zero --version --json
zero --help
zero host-features --json
zero new demo [--template elf64-pie|elf64-pie-simd|elf64-pie-avx2|elf64-pie-avx2-cet|elf64-pie-avx512|elf64-pie-avx512-cet|elf64-pie-cet|elf64-pie-arm64|elf64-pie-neon-arm64|elf64-pie-bti-arm64|elf64-pie-neon-bti-arm64]
zero search --file prog.hex (--label <name> | --query <text> | --mnemonic <op> | --bytes <hex> | --reg <r> | --syscall <name>)
zero slice --file prog.hex (--routine <name> | --label <name> | --lines <a..b> | --range <a..b>) [--with-disasm] [--raw]
zero index --file prog.hex [--target <id>]
zero verify-leaf [--target <id>] [--profile <id>] --file leaf.hex [--scope <spec>] [--compact]
zero fmt [--target <id>] --file leaf.hex --check
zero fmt --target <wasm-id> --fix-sizes [--profile <id>] [--require-padded] --file mod.hex
zero lint [--target <id>] --file leaf.hex [--scope <spec>] [--compact]
zero lint-offsets [--target <id>] --file prog.hex [--scope <spec>] [--compact]
zero write --project demo --range leaf_main \
  --leaf-file leaf.hex --intent-file intent.md --tests-file tests.json
zero verify --project demo [--compact]
zero test --project demo
zero run-leaf [--target <id>] [--profile <id>] --code-hex "<mem-order-hex>" --stdin-hex "616263" [--compact]
zero run-elf --elf demo/app --project demo --stdin-hex "616263" [--compact]
zero fuzz --project demo --iterations 200 --seed 1
zero symbols --elf path/to/binary [--match <substring>]
zero verify-leaf --elf path/to/binary --symbol <name>
zero receipt --project demo
zero mcp                                # stdio MCP server
```

Experimental coverage commands (`zero coverage` and `--coverage` on `test` / `fuzz` may change without a major release):

```sh
zero test --project demo --coverage --coverage-dir cov
zero coverage show --project demo --counters cov --only-uncovered
zero coverage export --project demo --counters cov --format lcov --listing-dir listings -o tested.info
```

- Pass `--compact` to `verify-leaf`, `verify`, `run-leaf`, `run-elf`, `lint`, and `lint-offsets` for concise single-line summary JSON (omitting passing instruction tables and runtime boilerplate while preserving exit codes and actionable refusal fields).
- On multi-routine `.hex` files (100+ lines), read only what you need: run `zero slice --file prog.hex --routine <name> --raw` directly when the routine name is known, use `zero search` to locate routines/instructions (`--label`, `--mnemonic`, `--bytes`, `--reg`, `--syscall`, `--calls`), and pass `--scope <routine|lines:a..b|0x..0x>` to `lint`, `lint-offsets`, `verify-leaf`, `verify-wasm-leaf`, `verify-elf`, or `validate-wasm` (the full check still runs). On small single-routine leaves, read the file directly.
- Default target is `linux-x86_64` (native `guest-exec` on Linux x86-64).
- `linux-aarch64` runs on the built-in AArch64 emulator on every host without `guest-exec`.
- `wasm32-*`, `wasm64-*`, and `wasm{32,64}-{core,browser}-threads` run on the built-in WebAssembly interpreter on every host.
- Every command refuses flags it does not read with exit code `2` before running anything.

## MCP server

When connected to `zero mcp` (`{ "mcpServers": { "zero": { "command": "zero", "args": ["mcp"] } } }`),
prefer its seven read-only tools over shell parsing for structured JSON reports:
`zero_verify`, `zero_prove`, `zero_test`, `zero_lint`, `zero_offset_propose`,
`zero_hex_index_search`, and `zero_hex_index_slice`. Arguments use snake_case names with closed
schemas (`additionalProperties: false`), `zero_test` runs declarative `tests/public.json` cases
only (no `--scripts`), and mutating commands (`new`, `create`, `edit`, `write`, `rollback`, `pack`,
`fmt`) stay on the CLI.

## Reference files

Locate this skill directory with `zero skills path zerolang`, then read only the topic needed:

- [references/targets.md](references/targets.md): x86-64, AArch64, wasm32, wasm64, and WebAssembly Threads ABIs, profiles, word order, and verified starter examples.
- [references/errors.md](references/errors.md): reading refusal JSON (`code`, `offset`, `violatedInvariant`, `source`), fixes, and common mistakes.
- [references/projects.md](references/projects.md): project layout, templates, `write` vs `edit` vs `offset propose`, `observe --flow`, `verify`, `symbols`, `audit`, `exceptions.json`, `rollback`.
- [references/catalog.md](references/catalog.md): `code.hex` bundles, `validate`, `verify`, `place`, `call rel32`, `--calls`, `infer-contract`, ELF symbol checks.
- [references/testing-and-fuzz.md](references/testing-and-fuzz.md): `tests/public.json`, `test --scripts`, `run-leaf`, `trace-leaf --predict`, `run-elf`, `fuzz`, `profile`, `zero mcp` tools and safety limits, experimental `coverage`, and opt-in `--experimental` flags.

Docs: https://zerolang.ai/docs
