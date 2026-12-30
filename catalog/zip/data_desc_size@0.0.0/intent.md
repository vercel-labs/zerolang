# zip/data_desc_size@0.0.0

Determine the exact byte size of a PKWARE ZIP Data Descriptor `[buf, buf + len)` given `is_zip64` (`0` for 32-bit sizes, `1` for 64-bit ZIP64 sizes). Detects the optional `"PK\x07\x08"` signature (`+4` bytes), validates `len >= size` and `is_zip64 <= 1`, and returns `12`, `16`, `20`, or `24` on success, or `-1` if invalid or truncated.

- ABI (x86_64): `rdi = buf` (readable, span `rsi`), `rsi = len`, `rdx = is_zip64` (`0 | 1`) -> `rax = size` (`-1`, `12`, `16`, `20`, or `24`).
- ABI (arm64): `x0 = buf` (readable, span `x1`), `x1 = len`, `x2 = is_zip64` (`0 | 1`) -> `x0 = size` (`-1`, `12`, `16`, `20`, or `24`).
- ABI (wasm32): `(buf: i32, len: i32, is_zip64: i32) -> i32`.
