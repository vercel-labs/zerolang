# sip/is_rtsp_version@0.0.0

## x86_64

Return `1` if `len >= 8` and `[buf, buf + 8)` matches `"RTSP/1.0"` (RFC 2326) or `"RTSP/2.0"` (RFC 7826), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `<8` bytes -> `0`; `"RTSP/1.0"`, `"RTSP/2.0"` -> `1`; `"RTSP/1.1"`, `"SIP/2.0"` -> `0`.

## arm64

Return `1` if `len >= 8` and `[buf, buf + 8)` matches `"RTSP/1.0"` (RFC 2326) or `"RTSP/2.0"` (RFC 7826), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `<8` bytes -> `0`; `"RTSP/1.0"`, `"RTSP/2.0"` -> `1`; `"RTSP/1.1"`, `"SIP/2.0"` -> `0`.
