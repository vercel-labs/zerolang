# pem/is_dek_info_hdr@0.0.0

## x86_64

Return `1` if `len >= 9` and `[buf, buf + 9)` starts with the legacy RFC 1421 encrypted-PEM header `"DEK-Info:"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).

## arm64

Return `1` iff `len >= 9` and `[buf, buf + 9) == "DEK-Info:"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` iff `len >= 9` and `[buf, buf + 9) == "DEK-Info:"`, else `0`.
