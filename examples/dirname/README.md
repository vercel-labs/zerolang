# dirname

- Total ELF64 size: **586 bytes** (176-byte static PIE header + 410 bytes x86-64 code)
- Behavior: strips the last non-slash component and trailing slashes from one or more paths, supporting `-z` (NUL terminator) and `--`, matching POSIX/GNU edge cases (`/`, `///`, `""`, `.`, `..`, `a/`, `/a///b///`).
