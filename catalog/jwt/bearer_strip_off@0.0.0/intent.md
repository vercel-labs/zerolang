# jwt/bearer_strip_off@0.0.0

## x86_64

Parse an HTTP `Authorization` Bearer header `[hdr, hdr + len)`: match ASCII case-insensitive `"Bearer"` followed by one or more SP/HTAB bytes and return the 0-based byte offset of the non-empty token, or `-1` if absent or malformed.

- ABI: `rdi = hdr` (readable, span `rsi`), `rsi = len` -> `rax = tok_off` (`-1` or `7..len-1`).
- Edge cases: `"Bearer abc"` -> `7`; `"bearer   	xyz"` -> `10`; `"BEARER a.b.c"` -> `7`; `"Bearer "` -> `-1`; `"Basic abc"` -> `-1`; `"BearerToken"` -> `-1`.

## arm64

Parse an HTTP `Authorization` Bearer header `[hdr, hdr + len)`: match ASCII case-insensitive `"Bearer"` followed by one or more SP/HTAB bytes and return the 0-based byte offset of the non-empty token, or `-1` if absent or malformed.

- ABI: `x0 = hdr` (readable, span `x1`), `x1 = len` -> `x0 = tok_off` (`-1` or `7..len-1`).
- Edge cases: `"Bearer abc"` -> `7`; `"bearer   	xyz"` -> `10`; `"BEARER a.b.c"` -> `7`; `"Bearer "` -> `-1`; `"Basic abc"` -> `-1`; `"BearerToken"` -> `-1`.
