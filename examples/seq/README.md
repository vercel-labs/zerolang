# seq

- Total ELF64 size: **970 bytes** (176-byte static PIE header + 794 bytes x86-64 code)
- Behavior: supports `seq LAST`, `seq FIRST LAST`, and `seq FIRST INCREMENT LAST` for signed 64-bit integers (including negative starts, negative increments, empty ranges, `--`, and `-s SEP`/`-sSEP`). Buffered 4 KiB stdout. Exits 1 with stderr diagnostic on missing/extra/invalid operands or zero increment.
