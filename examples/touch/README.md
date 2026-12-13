# touch

- Total ELF64 size: **699 bytes** (176-byte static PIE header + 523 bytes x86-64 code)
- Behavior: creates or opens files via `SYS_openat` and updates timestamps directly on the open descriptor via fd-based `SYS_utimensat(fd, NULL, ...)` before closing (falling back to pathname `SYS_utimensat` for `-c`, `-h`, or directories), supporting `-c` (no-create), `-a` (atime only), `-m` (mtime only), `-h` (`AT_SYMLINK_NOFOLLOW`), `--`, and multiple operands.
