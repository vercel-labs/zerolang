# whoami

- Total ELF64 size: **601 bytes** (176-byte static PIE header + 425 bytes x86-64 code)
- Behavior: invokes `SYS_geteuid`, reads `/etc/passwd` via `SYS_openat`/`SYS_read`, looks up the matching UID entry, and writes `<username>\n` to stdout. Rejects extra operands and unknown flags with exit status 1 and stderr output.
