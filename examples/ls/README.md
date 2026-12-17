# ls

- Total ELF64 size: **1898 bytes** (176-byte static PIE header + 1722 bytes x86-64 code)
- Behavior: lists the working directory, or the given operands, one name per line sorted by byte value (`LC_ALL=C`), reading entries with `SYS_getdents64` into a 64 KiB name pool and sorting a 24-byte record per entry. Dot entries stay hidden. Plain file operands are printed as given, directory operands are listed, and with more than one operand files come first followed by a `NAME:` header per directory. Operands that cannot be opened print `ls: cannot access 'NAME': REASON` and exit status 2.
