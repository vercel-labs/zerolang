# pem/is_dash_five@0.0.0

## x86_64

Return `1` if `len >= 5` and `[buf, buf + 5)` matches the 5-hyphen RFC 7468 boundary marker `"-----"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).

## arm64

Return `1` iff `len >= 5` and `[buf, buf + 5) == "-----"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` iff `len >= 5` and `[buf, buf + 5) == "-----"`, else `0`.
