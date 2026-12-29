# jpeg/is_jfif_app0@0.0.0

## x86_64

Return `1` if `len >= 16` and `[buf, buf + len)` starts with a JFIF v1.02 JPEG SOI (`ff d8`) + APP0 (`ff e0`) + `"JFIF\0"` at offset 6, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: 15 bytes -> `0`; valid JFIF header -> `1`; Exif APP1 -> `0`; `"JFIFX"` (non-NUL) -> `0`.

## arm64

Return `1` if `len >= 16` and `[buf, buf + len)` starts with a JFIF v1.02 JPEG SOI (`ff d8`) + APP0 (`ff e0`) + `"JFIF\0"` at offset 6, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 15 bytes -> `0`; valid JFIF header -> `1`; Exif APP1 -> `0`; `"JFIFX"` (non-NUL) -> `0`.
