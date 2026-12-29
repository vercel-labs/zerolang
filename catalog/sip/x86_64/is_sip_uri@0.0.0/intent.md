# sip/is_sip_uri@0.0.0

Return `1` if `[buf, buf + len)` starts with an ASCII case-insensitive RFC 3261 §19.1 `"sip:"` or `"sips:"` URI scheme, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `"sip:alice@atlanta.com"`, `"SIPS:bob@biloxi.com"` -> `1`; `"sips"` (no colon), `"http:"` -> `0`.
