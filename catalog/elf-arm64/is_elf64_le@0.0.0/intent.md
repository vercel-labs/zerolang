# elf-arm64/is_elf64_le@0.0.0

Return `1` if `len >= 64` (full ELF64 header) and `buf[0..7]` matches `"\x7fELF"` + `ELFCLASS64` (`2`) + `ELFDATA2LSB` (`1`) + `EV_CURRENT` (`1`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 63-byte header -> `0`; 64-byte ELF64 LE v1 -> `1`; ELF32 -> `0`; ELF64 BE -> `0`; bad EI_VERSION (`0` or `2`) -> `0`.
