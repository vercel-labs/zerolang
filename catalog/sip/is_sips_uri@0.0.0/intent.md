# sip/is_sips_uri@0.0.0

## x86_64

Return `1` if `len >= 5` and `[buf, buf + 5)` matches an ASCII case-insensitive RFC 3261 §19.1 `"sips:"` secure SIP URI scheme, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).

## arm64

Return `1` if `len >= 5` and `[buf, buf + 5)` matches ASCII case-insensitive `"sips:"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` if `len >= 5`, within 64 KiB linear memory, and `[buf, buf + 5)` matches ASCII case-insensitive `"sips:"`, else `0`.
