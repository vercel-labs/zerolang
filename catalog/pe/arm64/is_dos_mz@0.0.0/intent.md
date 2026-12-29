# pe-arm64/is_dos_mz@0.0.0

Return `1` if `len >= 64` (`sizeof(IMAGE_DOS_HEADER)`) and `buf[0..2]` matches `"MZ"` (`0x5a4d`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 63 bytes -> `0`; 64-byte MZ header -> `1`; `"ZM"` or ELF magic -> `0`.
