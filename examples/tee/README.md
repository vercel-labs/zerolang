# tee

- Total ELF64 size: **618 bytes** (176-byte static PIE header + 442 bytes x86-64 code)
- Behavior: copies arbitrary binary stdin to stdout and up to 63 output files (8 KiB chunks), supporting `-a` (append), `-i`, `--`, and literal `-` filenames. Continues writing to stdout and remaining valid files on open error, exiting 1 with a stderr diagnostic.
