# Intent: ls

## Purpose

Provide a standalone Linux x86-64 static PIE `W^X` ELF64 implementation of `ls` authored directly in instruction-framed hex (`src/x86_64/ls.hex`, 1898 bytes (176-byte static PIE header + 1722 bytes x86-64 code)) with no compiler, assembler, or linked library.

## Users

- Linux x86-64 command-line callers expecting behavior matching GNU coreutils `ls`
- Developers and agents verifying static PIE ELF64 structure, dual-decoder agreement, and differential CLI tests through `zero`

## Behavior and priorities

1. lists the working directory, or the given operands, one name per line sorted by byte value (`LC_ALL=C`), reading entries with `SYS_getdents64` into a 64 KiB name pool and sorting a 24-byte record per entry. Dot entries stay hidden. Plain file operands are printed as given, directory operands are listed, and with more than one operand files come first followed by a `NAME:` header per directory. Operands that cannot be opened print `ls: cannot access 'NAME': REASON` and exit status 2.
2. Strict static PIE `W^X` ELF64 header (176 bytes: `PT_LOAD` `PF_R|PF_X` and `PT_GNU_STACK` `PF_R|PF_W`) with zero disallowed instructions
3. Differential parity with GNU coreutils `ls` on stdout, stderr diagnostics, exit status, and filesystem side effects

## Out of scope

- Non-Linux or non-x86-64 targets, dynamic linking, or locale-dependent collation beyond `LC_ALL=C`
- Committing a prebuilt ELF binary (tests parse `src/x86_64/ls.hex` verbatim into a temporary executable)

## Trade-offs

- Direct Linux syscalls and fixed buffers keep binary size minimal and behavior deterministic at the cost of omitting rarely used GNU extensions
