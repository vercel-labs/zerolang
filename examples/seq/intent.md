# Intent: seq

## Purpose

Provide a standalone Linux x86-64 static PIE `W^X` ELF64 implementation of `seq` authored directly in instruction-framed hex (`src/x86_64/seq.hex`, 970 bytes (176-byte static PIE header + 794 bytes x86-64 code)) with no compiler, assembler, or linked library.

## Users

- Linux x86-64 command-line callers expecting behavior matching GNU coreutils `seq`
- Developers and agents verifying static PIE ELF64 structure, dual-decoder agreement, and differential CLI tests through `zero`

## Behavior and priorities

1. supports `seq LAST`, `seq FIRST LAST`, and `seq FIRST INCREMENT LAST` for signed 64-bit integers (including negative starts, negative increments, empty ranges, `--`, and `-s SEP`/`-sSEP`). Buffered 4 KiB stdout. Exits 1 with stderr diagnostic on missing/extra/invalid operands or zero increment.
2. Strict static PIE `W^X` ELF64 header (176 bytes: `PT_LOAD` `PF_R|PF_X` and `PT_GNU_STACK` `PF_R|PF_W`) with zero disallowed instructions
3. Differential parity with GNU coreutils `seq` on stdout, stderr diagnostics, exit status, and filesystem side effects

## Out of scope

- Non-Linux or non-x86-64 targets, dynamic linking, or locale-dependent collation beyond `LC_ALL=C`
- Committing a prebuilt ELF binary (tests parse `src/x86_64/seq.hex` verbatim into a temporary executable)

## Trade-offs

- Direct Linux syscalls and fixed buffers keep binary size minimal and behavior deterministic at the cost of omitting rarely used GNU extensions
