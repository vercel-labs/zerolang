# mkdir

- Total ELF64 size: **940 bytes** (176-byte static PIE header + 764 bytes x86-64 code)
- Behavior: creates one or more directories via `SYS_mkdir`, supporting `-p` (create parents, ignore existing directories while still rejecting existing non-directories via `O_DIRECTORY`), `-m OCTAL` (applied atomically via `SYS_umask` + `SYS_mkdir`, with `O_DIRECTORY|O_NOFOLLOW` + `SYS_fchmod` for special bits above `0777` and no pathname `SYS_chmod`), and `--`.
