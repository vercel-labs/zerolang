# jwt/compact_valid@0.0.0

## x86_64

Return `1` if `[tok, tok + len)` is a well-formed 3-segment RFC 7519 compact JWS/JWT (`header.payload.signature`, exactly 2 `'.'` delimiters, every segment non-empty unpadded Base64URL with `seg_len % 4 != 1`), else `0`.

- ABI: `rdi = tok` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: real HS256 JWT -> `1`; `"ab.cd.ef"` -> `1`; `"a.cd.ef"` (seg len 1) -> `0`; `"ab.cd."` (empty sig) -> `0`; `"ab.cd"` (2 parts) -> `0`; `"ab.cd.ef.gh"` (4 parts) -> `0`; padding `'='` -> `0`.

## arm64

Return `1` if `[tok, tok + len)` is a well-formed 3-segment RFC 7519 compact JWS/JWT (`header.payload.signature`, exactly 2 `'.'` delimiters, every segment non-empty unpadded Base64URL with `seg_len % 4 != 1`), else `0`.

- ABI: `x0 = tok` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: real HS256 JWT -> `1`; `"ab.cd.ef"` -> `1`; `"a.cd.ef"` (seg len 1) -> `0`; `"ab.cd."` (empty sig) -> `0`; `"ab.cd"` (2 parts) -> `0`; `"ab.cd.ef.gh"` (4 parts) -> `0`; padding `'='` -> `0`.
