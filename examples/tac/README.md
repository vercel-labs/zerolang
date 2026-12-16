# tac

- Total ELF64 size: **902 bytes** (176-byte static PIE header + 726 bytes x86-64 code)
- Behavior: reverses records of stdin or each named file independently using a `SYS_mmap`-backed 4 MiB buffer, supporting `-s SEP` (custom single/multi-byte or empty NUL separator), `-b` (attach separator before record), `--`, and `-` for stdin.
