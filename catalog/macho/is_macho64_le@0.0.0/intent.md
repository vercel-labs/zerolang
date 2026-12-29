# macho/is_macho64_le@0.0.0

## x86_64

Return `1` if `len >= 32` (`sizeof(mach_header_64)`) and `buf[0..4]` matches little-endian `MH_MAGIC_64` (`cf fa ed fe`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: 31 bytes -> `0`; 32-byte `MH_MAGIC_64` -> `1`; 32-bit Mach-O / Fat -> `0`.

## arm64

Return `1` if `len >= 32` (`sizeof(mach_header_64)`) and `buf[0..4]` matches little-endian `MH_MAGIC_64` (`cf fa ed fe`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 31 bytes -> `0`; 32-byte `MH_MAGIC_64` -> `1`; 32-bit Mach-O / Fat -> `0`.
