# Intent: rev

## Purpose

Provide a standalone Linux x86-64 static PIE `W^X` ELF64 implementation of `rev` authored directly in instruction-framed hex (`src/x86_64/rev.hex`, 741 bytes (176-byte static PIE header + 565 bytes x86-64 code)) with no compiler, assembler, or linked library.

## Users

- Linux x86-64 command-line callers expecting behavior matching util-linux `rev`
- Developers and agents verifying static PIE ELF64 structure, dual-decoder agreement, and differential CLI tests through `zero`

## Behavior and priorities

1. reverses bytes of each line from stdin or files, preserving empty lines and whether the final line has a trailing newline, supporting `--` and `-` for stdin. Compared against util-linux `rev` (GNU coreutils does not ship `rev`).
2. Strict static PIE `W^X` ELF64 header (176 bytes: `PT_LOAD` `PF_R|PF_X` and `PT_GNU_STACK` `PF_R|PF_W`) with zero disallowed instructions
3. Differential parity with util-linux `rev` on stdout, stderr diagnostics, exit status, and filesystem side effects

## Out of scope

- Non-Linux or non-x86-64 targets, dynamic linking, or locale-dependent collation beyond `LC_ALL=C`
- Committing a prebuilt ELF binary (tests parse `src/x86_64/rev.hex` verbatim into a temporary executable)

## Trade-offs

- Direct Linux syscalls and fixed buffers keep binary size minimal and behavior deterministic at the cost of omitting rarely used GNU extensions
