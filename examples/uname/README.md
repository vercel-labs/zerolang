# uname

- Total ELF64 size: **732 bytes** (176-byte static PIE header + 556 bytes x86-64 code)
- Behavior: invokes `SYS_uname` and prints the requested fields (`-s`, `-n`, `-r`, `-v`, `-m`, `-p`, `-i`, `-o`, `-a`, combined or repeated, defaulting to `-s`) in GNU canonical order. Rejects invalid flags and extra operands with exit status 1 and stderr output.
