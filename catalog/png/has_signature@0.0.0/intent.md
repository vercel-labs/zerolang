# png/has_signature@0.0.0

## x86_64

Return `1` if `len >= 8` and `[buf, buf + 8)` matches the 8-byte RFC 2083 PNG signature `89 50 4e 47 0d 0a 1a 0a`, else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: 7 bytes -> `0`; exact 8-byte PNG signature -> `1`; corrupted CRLF byte -> `0`; JPEG magic -> `0`.

## arm64

Return `1` if `len >= 8` and `[buf, buf + 8)` matches the 8-byte RFC 2083 PNG signature `89 50 4e 47 0d 0a 1a 0a`, else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: 7 bytes -> `0`; exact 8-byte PNG signature -> `1`; corrupted CRLF byte -> `0`; JPEG magic -> `0`.
