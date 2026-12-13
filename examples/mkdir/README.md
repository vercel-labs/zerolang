# mkdir

- Total ELF64 size: **811 bytes** (176-byte static PIE header + 635 bytes x86-64 code)
- Behavior: creates one or more directories via `SYS_mkdir`, supporting `-p` (create parents, ignore existing directories while still rejecting existing non-directories via `O_DIRECTORY`), `-m OCTAL` (exact mode via `SYS_chmod`), and `--`.
