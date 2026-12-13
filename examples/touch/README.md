# touch

- Total ELF64 size: **668 bytes** (176-byte static PIE header + 492 bytes x86-64 code)
- Behavior: creates nonexistent files via `SYS_openat` and updates timestamps via `SYS_utimensat`, supporting `-c` (no-create), `-a` (atime only), `-m` (mtime only), `-h` (`AT_SYMLINK_NOFOLLOW`), `--`, and multiple operands.
