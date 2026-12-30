# pdf/is_eof_marker@0.0.0

## x86_64

Return `1` if `len >= 5` and `[buf, buf + 5)` matches the ISO 32000-1 §7.5.5 PDF end-of-file marker `"%%EOF"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `"%%EO"` -> `0`; `"%%EOF"` / `"%%EOF\r\n"` -> `1`; `"%EOF"` or lowercase `"%%eof"` -> `0`.

## arm64

Return `1` if `len >= 5` and `[buf, buf + 5)` matches the ISO 32000-1 §7.5.5 PDF end-of-file marker `"%%EOF"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `"%%EO"` -> `0`; `"%%EOF"` / `"%%EOF\r\n"` -> `1`; `"%EOF"` or lowercase `"%%eof"` -> `0`.

## wasm32

Return `1` if `len >= 5` and `buf[0..5] == "%%EOF"`, else `0`.

- ABI: `(buf: i32, len: i32) -> valid: i32`.
