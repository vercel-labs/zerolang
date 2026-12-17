# wc

- Total ELF64 size: **1901 bytes** (176-byte static PIE header + 1725 bytes x86-64 code)
- Behavior: counts lines, words and bytes per operand through a 64 KiB `SYS_read` loop, supporting `-l`, `-w`, `-c` and combinations, `--`, `-` for stdin, and an empty operand list for stdin. Columns are right aligned to the width of the largest count, widened to seven columns when an input is not a regular file, and a `total` line follows when more than one operand is given. Unreadable operands print `wc: NAME: REASON` and exit status 1 after the remaining operands are counted.
