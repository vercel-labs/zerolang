# Intent: wc

## Purpose

Provide a standalone Linux x86-64 static PIE `W^X` ELF64 implementation of `wc` authored directly in instruction-framed hex (`src/x86_64/wc.hex`, 1901 bytes (176-byte static PIE header + 1725 bytes x86-64 code)) with no compiler, assembler, or linked library.

## Users

- Linux x86-64 command-line callers expecting behavior matching GNU coreutils `wc`
- Developers and agents verifying static PIE ELF64 structure, dual-decoder agreement, and differential CLI tests through `zero`

## Behavior and priorities

1. counts lines, words and bytes per operand through a 64 KiB `SYS_read` loop, supporting `-l`, `-w`, `-c` and combinations, `--`, `-` for stdin, and an empty operand list for stdin. Columns are right aligned to the width of the largest count, widened to seven columns when an input is not a regular file, and a `total` line follows when more than one operand is given. Unreadable operands print `wc: NAME: REASON` and exit status 1 after the remaining operands are counted.
2. Strict static PIE `W^X` ELF64 header (176 bytes: `PT_LOAD` `PF_R|PF_X` and `PT_GNU_STACK` `PF_R|PF_W`) with zero disallowed instructions
3. Differential parity with GNU coreutils `wc` on stdout, stderr diagnostics, exit status, and filesystem side effects

## Out of scope

- Non-Linux or non-x86-64 targets, dynamic linking, or locale-dependent collation beyond `LC_ALL=C`
- Committing a prebuilt ELF binary (tests parse `src/x86_64/wc.hex` verbatim into a temporary executable)

## Trade-offs

- Direct Linux syscalls and fixed buffers keep binary size minimal and behavior deterministic at the cost of omitting rarely used GNU extensions
