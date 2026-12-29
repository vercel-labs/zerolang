# Routine catalog and contracts

Catalog bundles are organized one folder per area under `catalog/<area>/`, with per-architecture bundles in `catalog/<area>/<arch>/<name>@<version>/` (`<arch>` in `x86_64`, `arm64`, `wasm32`, `wasm64`) and byte-identical shared files (`tests/public.json`, `intent.md`, `spec.json`) in `catalog/<area>/<name>@<version>/`. Top-level `-arm64`/`-wasm` folders are forbidden. Existing bundle IDs (`<area>/<name>`, `<area>-arm64/<name>`, `<area>-wasm/<name>`) resolve automatically. Each bundle seals `<arch>/code.hex` (or `src/<arch>/<name>.hex` in `zerolang-manifest-v2` bundles) as its verified machine-code source. WebAssembly bundles use `zerolang-wasm-contract-v1`. Manifests seal tests under `tests_digest` separately from `bundle_digest`.

## Discover, validate, verify, and place

```sh
zero catalog search [--q <query>] [--target <id>] [--profile <id>] [--domain <d>] [--limit N]
zero catalog show --id <domain/name[@ver]> [--target <id>] [--hex|--out <file>]
zero catalog validate --dir catalog/core/x86_64/find_byte@0.0.0
zero catalog verify --dir catalog/core/x86_64/find_byte@0.0.0
zero create app --range caller:4096:64 --range find_byte:4160:64 --leaf "31 c0 c3"
zero catalog place --project app (--bundle catalog/core/x86_64/find_byte@0.0.0 | --id core/find_byte) --range find_byte
```

- Use `zero catalog search` and `zero catalog show` (`--out <file>` writes verbatim `.hex` without printing bytes into context) instead of dumping the full catalog tree.
- `catalog place` requires an empty target range (`range-occupied` otherwise), copies bytes verbatim, pads slack, pins the bundle digest in `project.json` and the receipt, and prints `offset`, `summary`, `params`, `returns`, and `clobbers` directly so callers need no separate `contract.json` read. Never edit bytes inside a placed range.
- `zero verify` re-verifies placed bundles and checks caller preconditions against `contract.json`. `catalog verify` checks memory alignment, span-bounded AArch64 NEON loops, and AAPCS64 callee-saved SIMD registers (`v8`..`v15`).
- `verify-elf` enforces ISA profiles, `GNU_PROPERTY` notes, pinned CPUID/XGETBV gates, and optional `allowed_syscalls` (up to 128 Linux names in `project.json`). Use `zero project-abi` to change a raw-range project's profile.

## Calling a placed x86-64 bundle

Compute direct `call rel32` (`e8 <le32>`): `rel32 = callee_offset - (caller_offset + call_insn_offset + 5)`.
Example: `caller` at `4096` (`0x1000`), `find_byte` at `4160` (`0x1040`), `call` at offset `5` -> `rel32 = 0x36`:

```sh
zero write --project app --range caller --leaf-hex "ba 0a 00 00 00 e8 36 00 00 00 c3"
zero verify --project app
```

## Standalone call tables, ELF symbols, and contract inference

```sh
zero verify-leaf --file caller.hex --calls calls.json --caller-va 0x1000
zero infer-contract --file leaf.hex [--target <id>] [--profile <id>] [--id domain/name]
zero symbols --elf path/to/binary [--match <substring>]
zero verify-leaf --elf path/to/binary --symbol <name> [--symbol-va <va>] [--profile <id>]
zero infer-contract --elf path/to/binary --symbol <name> [--symbol-va <va>] [--profile <id>]
```

- `zero symbols` lists `STT_FUNC` and `STT_GNU_IFUNC` symbols in a `linux-x86_64` or `linux-aarch64` ELF64 binary and audits `PT_LOAD` / `PT_DYNAMIC`.
- `--elf --symbol` extracts one relocation-free function symbol and attaches `elf_symbol` provenance (`verification_subject_digest`).
