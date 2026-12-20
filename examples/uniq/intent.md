# Intent: uniq

## Purpose

Provide a standalone Linux x86-64 static PIE `W^X` ELF64 implementation of `uniq` authored directly in instruction-framed hex (`src/x86_64/uniq.hex`, 1062 bytes (176-byte static PIE header + 886 bytes x86-64 code)) with no compiler, assembler, or linked library.

## Users

- Linux x86-64 command-line callers expecting behavior matching GNU coreutils `uniq`
- Developers and agents verifying static PIE ELF64 structure, dual-decoder agreement, and differential CLI tests through `zero`

## Behavior and priorities

1. collapses adjacent duplicate lines from stdin or `INPUT [OUTPUT]`, supporting `-c` (7-wide right-aligned count), `-d` (duplicates only), `-u` (unique only), `-i` (ASCII case-insensitive comparison), `--`, and `-` for stdin/stdout.
2. Strict static PIE `W^X` ELF64 header (176 bytes: `PT_LOAD` `PF_R|PF_X` and `PT_GNU_STACK` `PF_R|PF_W`) with zero disallowed instructions
3. Differential parity with GNU coreutils `uniq` on stdout, stderr diagnostics, exit status, and filesystem side effects

## Out of scope

- Non-Linux or non-x86-64 targets, dynamic linking, or locale-dependent collation beyond `LC_ALL=C`
- Committing a prebuilt ELF binary (tests parse `src/x86_64/uniq.hex` verbatim into a temporary executable)

## Trade-offs

- Direct Linux syscalls and fixed buffers keep binary size minimal and behavior deterministic at the cost of omitting rarely used GNU extensions
