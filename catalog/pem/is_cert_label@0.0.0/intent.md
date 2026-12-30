# pem/is_cert_label@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is the exact RFC 7468 §5.1 X.509 certificate PEM label `"CERTIFICATE"` (`len == 11`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_cert` (`0 | 1`).

## arm64

Return `1` iff `[buf, buf + len) == "CERTIFICATE"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_cert` (`0 | 1`).

## wasm32

Return `1` iff `[buf, buf + len) == "CERTIFICATE"`, else `0`.
