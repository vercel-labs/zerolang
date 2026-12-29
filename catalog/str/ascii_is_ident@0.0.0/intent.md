# str/ascii_is_ident@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a valid non-empty ASCII identifier matching `[A-Za-z_][A-Za-z0-9_]*`, else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = 0 | 1`.

## arm64

Return `1` if `[buf, buf + len)` is a valid non-empty ASCII identifier matching `[A-Za-z_][A-Za-z0-9_]*`, else `0`.

- ABI: `x0 = buf`, `x1 = len` -> `x0 = 0 | 1`.

## wasm32

Return `1` if `[buf, buf + len)` is a valid non-empty ASCII identifier matching `[A-Za-z_][A-Za-z0-9_]*`, else `0`.

- ABI: `(i32 buf, i32 len) -> i32 valid` (WebAssembly32 linear memory).
