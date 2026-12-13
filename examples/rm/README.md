# rm

- Total ELF64 size: **764 bytes** (176-byte static PIE header + 588 bytes x86-64 code)
- Behavior: removes files and directories via `SYS_unlinkat`, `SYS_openat` (`O_DIRECTORY|O_NOFOLLOW`), and `SYS_getdents64`, supporting `-f` (ignore missing and empty operand list), `-d` (remove empty directories), `-r`/`-R` (recursive removal without following symlinks), and `--`.
