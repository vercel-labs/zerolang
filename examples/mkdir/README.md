# mkdir

- Total ELF64 size: **1127 bytes** (176-byte static PIE header + 951 bytes x86-64 code)
- Behavior: creates one or more directories by walking ancestor components with `SYS_openat` (`O_PATH | O_DIRECTORY`) to hold a pinned parent file descriptor, then calling `SYS_mkdirat` on the single basename component. Supports `-p` (create parents with `SYS_mkdirat`, ignore existing directories while rejecting existing non-directories via `O_PATH | O_DIRECTORY`), `-m OCTAL` (modes up to `0777` are applied atomically via `SYS_umask` + `SYS_mkdirat`, and modes with special bits above `0777` are created with owner `rwx` added and then narrowed through `SYS_openat(dirfd, basename, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)` + `SYS_fchmod` without reopening any ancestor path), and `--`.
