# pem/is_pubkey_label@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is the exact RFC 7468 §13 SubjectPublicKeyInfo PEM label `"PUBLIC KEY"` (`len == 10`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = is_pubkey` (`0 | 1`).

## arm64

Return `1` iff `[buf, buf + len) == "PUBLIC KEY"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = is_pubkey` (`0 | 1`).

## wasm32

Return `1` iff `[buf, buf + len) == "PUBLIC KEY"`, else `0`.
