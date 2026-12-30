# pdf/is_header@0.0.0

## x86_64

Return `1` if `len >= 8` and `[buf, buf + 8)` matches an ISO 32000 PDF file header (`"%PDF-1.0"`..`"%PDF-1.7"` or `"%PDF-2.0"`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `<8` bytes -> `0`; `%PDF-1.0`, `%PDF-1.7`, `%PDF-2.0` -> `1`; `%PDF-1.8`, `%PDF-2.1`, `%PDF-3.0` -> `0`.

## arm64

Return `1` if `len >= 8` and `[buf, buf + 8)` matches an ISO 32000 PDF file header (`"%PDF-1.0"`..`"%PDF-1.7"` or `"%PDF-2.0"`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `<8` bytes -> `0`; `%PDF-1.0`, `%PDF-1.7`, `%PDF-2.0` -> `1`; `%PDF-1.8`, `%PDF-2.1`, `%PDF-3.0` -> `0`.

## wasm32

Return `1` if `len >= 8` and `buf[0..8]` matches `"%PDF-1.[0-7]"` or `"%PDF-2.0"`, else `0`.

- ABI: `(buf: i32, len: i32) -> valid: i32`.
