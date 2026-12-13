# sort

- Total ELF64 size: **1511 bytes** (176-byte static PIE header + 1335 bytes x86-64 code)
- Behavior: O(N log N) stable bottom-up mergesort over `SYS_mmap`-allocated buffers, supporting lexicographical (`LC_ALL=C`), reverse (`-r`), numeric (`-n`), unique (`-u`), `-s`, `--`, stdin (`-`), and multiple input files. Exits 2 with stderr diagnostic on invalid options or unreadable files.
