# Projects, verification, and auditing

## Layout

`app` (image + trap slack), `project.json` (schema, target, ABI, ranges, `catalog_ranges`, optional `allowed_syscalls`), `intent.md`, `tests/public.json`, `exceptions.json` (optional byte-pinned waivers), `revisions/<sha256>/{app,receipt.json}` + `revisions/current`.

## Templates (`leaf_main` at `0x1100` / 4352)

| Template | Target | `leaf_main` | Envelope / profile |
| --- | --- | --- | --- |
| `elf64-pie` | `linux-x86_64` | 128 B | 147 B PIE at `0x1000` (`zerolang-leaf-v1`) |
| `elf64-pie-simd` | `linux-x86_64` | 3840 B | Same envelope (`zerolang-simd-v1`) |
| `elf64-pie-cet` | `linux-x86_64` | 128 B | CET (IBT+SHSTK, `endbr64`) + 4 KiB guard gaps (`zerolang-leaf-v1`) |
| `elf64-pie-avx2` / `-avx2-cet` | `linux-x86_64` | 3840 B | `x86-64-v3` note + CPUID/XGETBV gate (+ CET/guard gaps) (`zerolang-avx2-v1`) |
| `elf64-pie-avx512` / `-avx512-cet` | `linux-x86_64` | 3840 B | `x86-64-v4` note + CPUID/XGETBV(`0xe6`) gate (+ CET/guard gaps) (`zerolang-avx512-v1`) |
| `elf64-pie-arm64` / `-neon-arm64` | `linux-aarch64` | 128 B / 3840 B | 160 B AArch64 PIE at `0x1000` (`zerolang-leaf-arm64-v1` / `zerolang-neon-arm64-v1`) |
| `elf64-pie-bti-arm64` / `-neon-bti-arm64` | `linux-aarch64` | 128 B / 3840 B | BTI+PAC note + 64 KiB guard gaps (`zerolang-leaf-arm64-v1` / `zerolang-neon-arm64-v1`) |

## Commands

```sh
zero new demo --template elf64-pie-arm64
zero create multi --range caller:4096:64 --range helper:4160:64 --leaf "31 c0 c3"
zero project-abi --project multi --abi zerolang-simd-v1       # raw-range projects only
zero observe --project demo --range leaf_main --flow
# First write over template may replace intent.md and tests/public.json (criteria freeze after)
zero write --project demo --range leaf_main --leaf-file leaf.hex --intent-file intent.md --tests-file tests.json
# Length change: compute branch displacements first, then write without criteria flags
zero offset propose --project demo --range leaf_main --at 5 --expected "b8 01 00 00 00" --new "31 c0"
zero write --project demo --range leaf_main --leaf-file leaf.hex
# Equal-length patch inside used_length
zero edit --project demo --range leaf_main --offset 13 --expected "48 01 c8" --new "48 01 d0"
# Verify, audit, history, rollback, servers
zero verify --project demo [--source leaf.hex] [--cet optional|required] [--require-guard-gaps] [--full]
zero verify-elf --elf demo/app --project demo [--layout envelope|standalone]
zero symbols --elf path/to/binary [--match <substring>]
zero verify-leaf --elf path/to/binary --symbol <name> [--symbol-va <va>]
# Foreign Mach-O (thin or Universal/Fat with --arch x86_64|arm64)
zero verify-macho --macho path/to/binary [--arch arm64|x86_64] [--allow-syscalls write] [--require-code-signature]
zero symbols --macho path/to/binary [--arch arm64|x86_64] [--match <substring>]
zero macho-patch-check --macho path/to/binary [--arch arm64|x86_64] --symbol <name> --abi aapcs64 --signature u64-to-u64 --replacement-hex "..." [--ad-hoc-resign] --out patched.bin
zero audit --project demo [--source leaf.hex] [--fuzz-report fuzz.json]
zero revisions --project demo && zero receipt --project demo
zero rollback --project demo --to <sha256-digest>
zero lsp [--target linux-x86_64|linux-aarch64]
zero mcp
```
