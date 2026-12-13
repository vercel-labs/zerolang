# uniq

- Total ELF64 size: **1062 bytes** (176-byte static PIE header + 886 bytes x86-64 code)
- Behavior: collapses adjacent duplicate lines from stdin or `INPUT [OUTPUT]`, supporting `-c` (7-wide right-aligned count), `-d` (duplicates only), `-u` (unique only), `-i` (ASCII case-insensitive comparison), `--`, and `-` for stdin/stdout.
