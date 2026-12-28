# jpeg-arm64/is_exif_app1@0.0.0

Return `1` if `len >= 16` and `[buf, buf + len)` starts with an Exif 2.3 JPEG SOI (`ff d8`) + APP1 (`ff e1`) + `"Exif\0\0"` at offset 6, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 15 bytes -> `0`; valid Exif header -> `1`; JFIF APP0 -> `0`; missing second NUL (`Exif\0\x01`) -> `0`.
