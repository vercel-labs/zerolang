# tr

- Total ELF64 size: **1200 bytes** (176-byte static PIE header + 1024 bytes x86-64 code)
- Behavior: translates, deletes (`-d`), squeezes (`-s`), and complements (`-c`/`-C`) bytes on stdin (including combined `-ds`, `-dc`, `-cs`, `-dcs`, `--`), with character ranges (`a-z`), backslash escapes (`\n`, `\t`, `\r`, `\a`, `\b`, `\f`, `\v`, `\\`), and octal escapes (`\NNN`).
