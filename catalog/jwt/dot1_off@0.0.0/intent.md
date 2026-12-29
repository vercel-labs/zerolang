# jwt/dot1_off@0.0.0

## x86_64

Return the 0-based byte offset of the first `'.'` (`0x2E`) separating header from payload in compact JWT `[tok, tok + len)` (requiring a non-empty header before `'.'`), or `-1` if absent or leading.

- ABI: `rdi = tok` (readable, span `rsi`), `rsi = len` -> `rax = dot1` (`-1` or `1..len-1`).
- Edge cases: `""` -> `-1`; `".b.c"` -> `-1`; `"no_dots"` -> `-1`; `"ab.cd.ef"` -> `2`; real HS256 JWT -> `20`.

## arm64

Return the 0-based byte offset of the first `'.'` (`0x2E`) separating header from payload in compact JWT `[tok, tok + len)` (requiring a non-empty header before `'.'`), or `-1` if absent or leading.

- ABI: `x0 = tok` (readable, span `x1`), `x1 = len` -> `x0 = dot1` (`-1` or `1..len-1`).
- Edge cases: `""` -> `-1`; `".b.c"` -> `-1`; `"no_dots"` -> `-1`; `"ab.cd.ef"` -> `2`; real HS256 JWT -> `20`.
