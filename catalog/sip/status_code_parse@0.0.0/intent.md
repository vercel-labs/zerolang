# sip/status_code_parse@0.0.0

## x86_64

Parse a 3-digit ASCII RFC 3261 §21 SIP/RTSP response status code (`100..699`) at `[buf, buf + 3)` when `len >= 3`: returns `(b0 - '0') * 100 + (b1 - '0') * 10 + (b2 - '0')` iff `b0 in '1'..'6'` and `b1, b2 in '0'..'9'`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = code` (`-1 | 100..699`).

## arm64

Parse a 3-digit ASCII RFC 3261 §21 SIP/RTSP response status code (`100..699`) at `[buf, buf + 3)` when `len >= 3`, else `-1`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = code` (`-1 | 100..699`).

## wasm32

Parse a 3-digit ASCII SIP/RTSP response status code (`100..699`) at `[buf, buf + 3)` when `len >= 3` and within 64 KiB linear memory, else `-1`.
