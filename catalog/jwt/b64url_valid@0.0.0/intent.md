# jwt/b64url_valid@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a valid non-empty unpadded RFC 7515 / RFC 4648 §5 Base64URL segment (`len >= 1`, `len % 4 != 1`, and every byte in `[A-Za-z0-9_-]`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"a"` (len 1) -> `0`; `"ab"` (len 2) -> `1`; `"abc"` -> `1`; `"abcd"` -> `1`; `"abcde"` (len 5) -> `0`; `"ab=="` (padding) -> `0`; `"a+b/"` (std b64) -> `0`.

## arm64

Return `1` if `[buf, buf + len)` is a valid non-empty unpadded RFC 7515 / RFC 4648 §5 Base64URL segment (`len >= 1`, `len % 4 != 1`, and every byte in `[A-Za-z0-9_-]`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"a"` (len 1) -> `0`; `"ab"` (len 2) -> `1`; `"abc"` -> `1`; `"abcd"` -> `1`; `"abcde"` (len 5) -> `0`; `"ab=="` (padding) -> `0`; `"a+b/"` (std b64) -> `0`.
