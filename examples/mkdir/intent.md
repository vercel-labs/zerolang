# Intent: mkdir

## Purpose

Provide a standalone Linux x86-64 static PIE `W^X` ELF64 implementation of `mkdir` authored directly in instruction-framed hex (`src/x86_64/mkdir.hex`, 1127 bytes (176-byte static PIE header + 951 bytes x86-64 code)) with no compiler, assembler, or linked library.

## Users

- Linux x86-64 command-line callers expecting behavior matching GNU coreutils `mkdir`
- Developers and agents verifying static PIE ELF64 structure, dual-decoder agreement, and differential CLI tests through `zero`

## Behavior and priorities

1. creates one or more directories by walking ancestor components with `SYS_openat` (`O_PATH | O_DIRECTORY`) to hold a pinned parent file descriptor, then calling `SYS_mkdirat` on the single basename component. Supports `-p` (create parents with `SYS_mkdirat`, ignore existing directories while rejecting existing non-directories via `O_PATH | O_DIRECTORY`), `-m OCTAL` (modes up to `0777` are applied atomically via `SYS_umask` + `SYS_mkdirat`, and modes with special bits above `0777` are created with owner `rwx` added and then narrowed through `SYS_openat(dirfd, basename, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)` + `SYS_fchmod` without reopening any ancestor path), and `--`.
2. Strict static PIE `W^X` ELF64 header (176 bytes: `PT_LOAD` `PF_R|PF_X` and `PT_GNU_STACK` `PF_R|PF_W`) with zero disallowed instructions
3. Differential parity with GNU coreutils `mkdir` on stdout, stderr diagnostics, exit status, and filesystem side effects

## Out of scope

- Non-Linux or non-x86-64 targets, dynamic linking, or locale-dependent collation beyond `LC_ALL=C`
- Committing a prebuilt ELF binary (tests parse `src/x86_64/mkdir.hex` verbatim into a temporary executable)

## Trade-offs

- Direct Linux syscalls and fixed buffers keep binary size minimal and behavior deterministic at the cost of omitting rarely used GNU extensions
