# sleep

- Total ELF64 size: **580 bytes** (176-byte static PIE header + 404 bytes x86-64 code)
- Behavior: parses one or more decimal durations with optional `s`/`m`/`h`/`d` suffixes, sums them, and calls `nanosleep` (restarting on `EINTR`). Exits 1 with a diagnostic on stderr for missing or invalid operands.
