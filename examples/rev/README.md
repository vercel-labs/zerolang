# rev

- Total ELF64 size: **741 bytes** (176-byte static PIE header + 565 bytes x86-64 code)
- Behavior: reverses bytes of each line from stdin or files, preserving empty lines and whether the final line has a trailing newline, supporting `--` and `-` for stdin. Compared against util-linux `rev` (GNU coreutils does not ship `rev`).
