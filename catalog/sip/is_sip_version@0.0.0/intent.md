# sip/is_sip_version@0.0.0

## x86_64

Return `1` if `len >= 7` and `[buf, buf + 7)` matches the RFC 3261 §7.1 SIP protocol version `"SIP/2.0"`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `<7` bytes -> `0`; `"SIP/2.0 200 OK"` -> `1`; `"SIP/1.0"` or `"HTTP/1.1"` -> `0`.

## arm64

Return `1` if `len >= 7` and `[buf, buf + 7)` matches the RFC 3261 §7.1 SIP protocol version `"SIP/2.0"`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `<7` bytes -> `0`; `"SIP/2.0 200 OK"` -> `1`; `"SIP/1.0"` or `"HTTP/1.1"` -> `0`.
