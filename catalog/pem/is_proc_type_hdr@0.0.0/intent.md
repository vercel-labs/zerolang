# pem/is_proc_type_hdr@0.0.0

## x86_64

Return `1` if `len >= 10` and `[buf, buf + 10)` starts with the legacy RFC 1421 encrypted-PEM header `"Proc-Type:"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).

## arm64

Return `1` iff `len >= 10` and `[buf, buf + 10) == "Proc-Type:"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` iff `len >= 10` and `[buf, buf + 10) == "Proc-Type:"`, else `0`.
