# printenv

- Total ELF64 size: **626 bytes** (176-byte static PIE header + 450 bytes x86-64 code)
- Behavior: reads `envp` directly from the Linux initial process stack, printing all `KEY=VALUE` entries (no operands) or looking up specific variable names (rejecting names containing `=`), supporting `-0` (NUL terminator) and `--`. Exits 0 if all found, 1 if any variable is missing, 2 on invalid option.
