# pem/is_pem_body_valid@0.0.0

## x86_64

Return `1` if every byte in `[buf, buf + len)` is a legal RFC 7468 §2 PEM Base64 body character (`[A-Za-z0-9+/=]` or `SP`/`HT`/`LF`/`CR`), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: empty->`1`; wrapped Base64 lines with CRLF/LF->`1`; boundary dash `'-'` or `':'` inside body->`0`.

## arm64

Return `1` if every byte in `[buf, buf + len)` is a legal RFC 7468 §2 PEM Base64 body character (`[A-Za-z0-9+/=]` or `SP`/`HT`/`LF`/`CR`), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: empty->`1`; wrapped Base64 lines with CRLF/LF->`1`; boundary dash `'-'` or `':'` inside body->`0`.
