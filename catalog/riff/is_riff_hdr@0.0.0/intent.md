# riff/is_riff_hdr@0.0.0

Return `1` if `len >= 12` and `[buf, buf + 4)` matches the RIFF container signature `"RIFF"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: 11 bytes -> `0`; 12-byte RIFF header -> `1`; `"RIFX"` (big-endian) or `"FORM"` (IFF) -> `0`.
