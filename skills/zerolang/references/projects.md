# Projects, verification, and auditing

## Layout

```text
project/
  app                     executable image (named ranges + trap slack)
  project.json            schema, target, ABI, ranges, catalog_ranges, optional allowed_syscalls
  intent.md               behavior, non-goals, limits, rulings
  tests/public.json       literal test cases
  exceptions.json         optional reviewed byte-pinned waivers
  revisions/              immutable <sha256>/app + HMAC receipt.json + current
```

## Templates

| Template | Target | `leaf_main` offset | Envelope |
| --- | --- | --- | --- |
| `elf64-pie` | `linux-x86_64` | `0x1100` (4352), 128 B | 147 B pinned PIE envelope at `0x1000` |
| `elf64-pie-simd` | `linux-x86_64` | `0x1100` (4352), 3840 B | Same envelope; `zerolang-simd-v1` profile |
| `elf64-pie-cet` | `linux-x86_64` | `0x1100` (4352), 128 B | CET (IBT+SHSTK, `endbr64`) + 4 KiB guard gaps |
| `elf64-pie-arm64` | `linux-aarch64` | `0x1100` (4352), 128 B | 160 B pinned AArch64 PIE envelope at `0x1000` |

## Commands

```sh
# Create from template or raw multi-range layout
zero new demo --template elf64-pie-arm64
zero create multi --range caller:4096:64 --range helper:4160:64 --leaf "31 c0 c3"

# Move a raw-range project to another ISA profile (refused for an ELF project and a verify-only profile)
zero project-abi --project multi --abi zerolang-simd-v1

# Inspect bytes and verifier abstract state before every instruction
zero observe --project demo --range leaf_main --flow

# First write over template may replace intent.md and tests/public.json (criteria freeze after)
zero write --project demo --range leaf_main --leaf-file leaf.hex \
  --intent-file intent.md --tests-file tests.json

# Subsequent length change: compute branch displacements first, then write without criteria flags
zero offset propose --project demo --range leaf_main --at 5 --expected "b8 01 00 00 00" --new "31 c0"
zero write --project demo --range leaf_main --leaf-file leaf.hex

# Equal-length patch inside used_length
zero edit --project demo --range leaf_main --offset 13 --expected "48 01 c8" --new "48 01 d0"

# Whole-project verification (ELF64, ranges, placed catalog bundles, exceptions, optional lint)
zero verify --project demo [--source leaf.hex] [--cet optional|required] [--require-guard-gaps] [--full]
zero verify-elf --elf demo/app --project demo [--layout envelope|standalone]

# Audit exceptions.json (zerolang-exceptions-v1) and inline @unsafe source markers
zero audit --project demo [--source leaf.hex] [--fuzz-report fuzz.json]

# History and rollback
zero revisions --project demo
zero receipt --project demo
zero rollback --project demo --to <sha256-digest>
```
