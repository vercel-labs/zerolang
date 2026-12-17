# cat

- Total ELF64 size: **703 bytes** (176-byte static PIE header + 527 bytes x86-64 code)
- Behavior: copies each named file, and `-` or an empty operand list for stdin, to stdout through a 64 KiB `SYS_read`/`SYS_write` loop. A file that cannot be opened, and a directory that cannot be read, produce a diagnostic on stderr (`cat: NAME: REASON`) and exit status 1 while the remaining operands are still copied.
