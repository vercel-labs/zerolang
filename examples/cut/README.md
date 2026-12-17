# cut

- Total ELF64 size: **1507 bytes** (176-byte static PIE header + 1331 bytes x86-64 code)
- Behavior: extracts selected bytes/characters (`-b`, `-c`) or delimited fields (`-f`, `-d`, `-s`) from stdin or files, supporting single indices (`N`), closed ranges (`N-M`), open ranges (`N-`, `-M`), comma-separated lists, ascending deduplicated output order, `--`, and `-` for stdin.
