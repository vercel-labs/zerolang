# Routine catalog and contracts

Catalog bundles live under `catalog/<domain>/<name>@<version>/` (108 bundles across 12 domains:
`arena`, `cli`, `core`, `geom`, `img`, `math`, `rast`, `rng`, `shade`, `sys`, `sys-arm64`, and
`utf8`, totaling 17,489 code bytes and 483 public cases across 89 x86-64 and 19 AArch64 bundles,
including 18 `sys-arm64` syscall wrappers and AArch64 NEON `catalog/img/row_dirty_mask64@0.0.0`).
`<arch>/code.hex` (or `src/<arch>/<name>.hex` in `zerolang-manifest-v2` bundles such as `cli/`,
`utf8/`, and `wasm/bounded_wait32`) is the machine-code source (no `code.bin`). WebAssembly catalog
routines use `zerolang-wasm-contract-v1` and verify through `validate-wasm` and `verify-wasm-leaf`. Manifests seal test files under `tests_digest`
separately from `bundle_digest`, and 73 bundles execute contract-driven `zerolang-catalog-cases-v2`
public cases (entry integer and `xmm` vector registers, writable buffers, post-image checks,
multi-step stateful sequences, and bounded syscalls).

## Validate, verify, and place

```sh
zero catalog validate --dir catalog/core/find_byte@0.0.0
zero catalog verify --dir catalog/core/find_byte@0.0.0
zero create app --range caller:4096:64 --range find_byte:4160:64 --leaf "31 c0 c3"
zero catalog place --project app --bundle catalog/core/find_byte@0.0.0 --range find_byte
```

- `catalog place` requires an empty target range (`range-occupied` otherwise), copies bytes verbatim
  from `code.hex`, pads slack, and pins the bundle digest in `project.json` and the receipt.
- Never edit bytes inside a placed range.
- `zero verify` re-verifies every placed bundle and checks caller preconditions against `contract.json`.
- `catalog verify` checks the alignment every access requires at the addresses the bundle places at
  (`unaligned-memory-access`), verifies AArch64 span-bounded NEON loops under their declared
  `isa_profile`, and refuses writes or declared clobbers on AAPCS64 callee-saved SIMD registers
  `v8` through `v15`. `verify-elf` applies the project's ISA profile, checks `x86-64-v2` through
  `x86-64-v4` `GNU_PROPERTY` notes and pinned CPUID/XGETBV startup gates, and enforces the
  `allowed_syscalls` policy. An ELF project may declare `allowed_syscalls` (up to 128 canonical
  Linux names) in `project.json`, and a raw-range project can take another profile with
  `zero project-abi`.

## Calling a placed x86-64 bundle

Compute direct `call rel32` (`e8 <le32>`):

```text
rel32 = callee_offset - (caller_offset + call_insn_offset + 5)
```

Example: `caller` at `4096` (`0x1000`), `find_byte` at `4160` (`0x1040`), `call` at offset `5`:
`rel32 = 0x1040 - (0x1000 + 5 + 5) = 0x36`.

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

- `zero symbols` lists `STT_FUNC` and `STT_GNU_IFUNC` symbols in a `linux-x86_64` or
  `linux-aarch64` ELF64 binary and audits `PT_LOAD` page mapping and `PT_DYNAMIC` relocations.
- `--elf` with `--symbol` extracts one relocation-free function symbol (auto-detecting the target
  architecture) and attaches an `elf_symbol` provenance object with `verification_subject_digest`.
