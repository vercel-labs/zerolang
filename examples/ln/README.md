# ln

- Total ELF64 size: **800 bytes** (176-byte static PIE header + 624 bytes x86-64 code)
- Behavior: creates hard links (`SYS_link`) and symbolic links (`-s`, `SYS_symlink`), supporting `-f` (force unlink on `EEXIST`), `-n` (no-dereference destination symlink), single-operand links into CWD, multi-target links into an existing directory, and `--`.
