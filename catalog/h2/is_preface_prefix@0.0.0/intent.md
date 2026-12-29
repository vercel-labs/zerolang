# h2/is_preface_prefix@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` begins with the 24-byte RFC 9113 §3.4 HTTP/2 client connection preface (`"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = matched` (`0 | 1`).
- Edge cases: exact 24-byte preface -> `1`; preface + SETTINGS frame -> `1`; 23-byte truncated preface -> `0`; HTTP/1.1 GET -> `0`; 1-byte tamper in final chunk -> `0`.

## arm64

Return `1` if `[buf, buf + len)` begins with the 24-byte RFC 9113 §3.4 HTTP/2 client connection preface (`"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = matched` (`0 | 1`).
- Edge cases: exact 24-byte preface -> `1`; preface + SETTINGS frame -> `1`; 23-byte truncated preface -> `0`; HTTP/1.1 GET -> `0`; 1-byte tamper in final chunk -> `0`.
