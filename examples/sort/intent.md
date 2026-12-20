# Intent: sort

## Purpose

Provide a standalone Linux x86-64 static PIE `W^X` ELF64 implementation of `sort` authored directly in instruction-framed hex (`src/x86_64/sort.hex`, 1524 bytes (176-byte static PIE header + 1348 bytes x86-64 code)) with no compiler, assembler, or linked library.

## Users

- Linux x86-64 command-line callers expecting behavior matching GNU coreutils `sort`
- Developers and agents verifying static PIE ELF64 structure, dual-decoder agreement, and differential CLI tests through `zero`

## Behavior and priorities

1. O(N log N) stable bottom-up mergesort over `SYS_mmap`-allocated buffers, supporting lexicographical (`LC_ALL=C`), reverse (`-r`), numeric (`-n`), unique (`-u`), `-s`, `--`, stdin (`-`), and multiple input files. Exits 2 with stderr diagnostic on invalid options or unreadable files.
2. Strict static PIE `W^X` ELF64 header (176 bytes: `PT_LOAD` `PF_R|PF_X` and `PT_GNU_STACK` `PF_R|PF_W`) with zero disallowed instructions
3. Differential parity with GNU coreutils `sort` on stdout, stderr diagnostics, exit status, and filesystem side effects

## Out of scope

- Non-Linux or non-x86-64 targets, dynamic linking, or locale-dependent collation beyond `LC_ALL=C`
- Committing a prebuilt ELF binary (tests parse `src/x86_64/sort.hex` verbatim into a temporary executable)

## Trade-offs

- Direct Linux syscalls and fixed buffers keep binary size minimal and behavior deterministic at the cost of omitting rarely used GNU extensions
