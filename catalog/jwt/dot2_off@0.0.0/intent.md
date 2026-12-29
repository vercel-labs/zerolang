# jwt/dot2_off@0.0.0

## x86_64

Return the 0-based byte offset of the second `'.'` (`0x2E`) separating payload from signature in 3-segment compact JWT `[tok, tok + len)` (requiring non-empty header, payload, and signature and no third dot), or `-1` if malformed.

- ABI: `rdi = tok` (readable, span `rsi`), `rsi = len` -> `rax = dot2` (`-1` or `3..len-2`).
- Edge cases: `"ab.cd.ef"` -> `5`; real HS256 JWT -> `40`; `"ab.cd"` -> `-1`; `"ab..ef"` -> `-1`; `"ab.cd."` -> `-1`; `"ab.cd.ef.gh"` -> `-1`.

## arm64

Return the 0-based byte offset of the second `'.'` (`0x2E`) separating payload from signature in 3-segment compact JWT `[tok, tok + len)` (requiring non-empty header, payload, and signature and no third dot), or `-1` if malformed.

- ABI: `x0 = tok` (readable, span `x1`), `x1 = len` -> `x0 = dot2` (`-1` or `3..len-2`).
- Edge cases: `"ab.cd.ef"` -> `5`; real HS256 JWT -> `40`; `"ab.cd"` -> `-1`; `"ab..ef"` -> `-1`; `"ab.cd."` -> `-1`; `"ab.cd.ef.gh"` -> `-1`.
