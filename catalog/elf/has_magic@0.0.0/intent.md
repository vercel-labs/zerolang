# elf/has_magic@0.0.0

## x86_64

Return `1` if `len >= 16` (`EI_NIDENT`) and `[buf, buf + 4)` matches the ELF magic `0x7f 'E' 'L' 'F'`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `<16` bytes -> `0`; valid 16-byte ELF ident -> `1`; Mach-O / PE / script magic -> `0`.

## arm64

Return `1` if `len >= 16` (`EI_NIDENT`) and `[buf, buf + 4)` matches the ELF magic `0x7f 'E' 'L' 'F'`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `<16` bytes -> `0`; valid 16-byte ELF ident -> `1`; Mach-O / PE / script magic -> `0`.
