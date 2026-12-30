# riff/is_riff_hdr@0.0.0

## x86_64

Return `1` if `len >= 12` and `[buf, buf + 4)` matches the RIFF container signature `"RIFF"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: 11 bytes -> `0`; 12-byte RIFF header -> `1`; `"RIFX"` (big-endian) or `"FORM"` (IFF) -> `0`.

## arm64

Return `1` if `len >= 12` and `[buf, buf + 4)` matches the RIFF container signature `"RIFF"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 11 bytes -> `0`; 12-byte RIFF header -> `1`; `"RIFX"` (big-endian) or `"FORM"` (IFF) -> `0`.

## wasm32

Return `1` if `len >= 12` and `buf[0..4] == "RIFF"`, else `0`.

- ABI: `(buf: i32, len: i32) -> valid: i32`.
