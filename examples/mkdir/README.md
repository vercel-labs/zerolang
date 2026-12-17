# mkdir

- Total ELF64 size: **952 bytes** (176-byte static PIE header + 776 bytes x86-64 code)
- Behavior: creates one or more directories via `SYS_mkdir`, supporting `-p` (create parents, ignore existing directories while still rejecting existing non-directories via `O_DIRECTORY`), `-m OCTAL` (modes up to `0777` applied atomically via `SYS_umask` + `SYS_mkdir`; a mode with special bits above `0777` is created with owner `rwx` added and then narrowed to the exact mode through `O_DIRECTORY|O_NOFOLLOW` + `SYS_fchmod`, because the kernel drops `S_ISGID` and `S_ISUID` from the mode given to `SYS_mkdir`; no pathname `SYS_chmod`), and `--`.
