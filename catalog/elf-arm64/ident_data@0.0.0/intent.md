# elf-arm64/ident_data@0.0.0

Return the ELF `EI_DATA` byte (`1`=LSB little-endian, `2`=MSB big-endian) from `buf[5]` if `len >= 16` and magic matches `"\x7fELF"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = data` (`0 | 1 | 2`).
- Edge cases: LSB -> `1`; MSB -> `2`; `EI_DATA == 0` or `3` -> `0`; `<16` bytes or bad magic -> `0`.
