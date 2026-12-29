# mime/boundary_valid@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a valid RFC 2046 §5.1.1 multipart boundary (`1 <= len <= 70`, every byte in `bchars`, final byte not `' '`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"----WebKitFormBoundary7MA4"` -> `1`; `"a b"` -> `1`; `"a "` -> `0`; `" "` -> `0`; `"a;b"` -> `0`; 70 `'x'`s -> `1`; 71 `'x'`s -> `0`.

## arm64

Return `1` if `[buf, buf + len)` is a valid RFC 2046 §5.1.1 multipart boundary (`1 <= len <= 70`, every byte in `bchars`, final byte not `' '`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"----WebKitFormBoundary7MA4"` -> `1`; `"a b"` -> `1`; `"a "` -> `0`; `" "` -> `0`; `"a;b"` -> `0`; 70 `'x'`s -> `1`; 71 `'x'`s -> `0`.
