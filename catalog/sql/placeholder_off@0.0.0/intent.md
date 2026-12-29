# sql/placeholder_off@0.0.0

## x86_64

Return the 0-based byte offset of the first unquoted `'?'` SQL bind-parameter placeholder in `[buf, buf + len)`, skipping `'?'` inside single-quoted SQL literals (`'...'` with `''` escapes), or `-1` if absent.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = off` (`-1` or `0..len-1`).
- Edge cases: `""` -> `-1`; `"SELECT ?"` -> `7`; `"WHERE a='?' AND b=?"` -> `18`; `"WHERE a='it''s?' AND b=?"` -> `23`; `"WHERE a='?'"` -> `-1`.

## arm64

Return the 0-based byte offset of the first unquoted `'?'` SQL bind-parameter placeholder in `[buf, buf + len)`, skipping `'?'` inside single-quoted SQL literals (`'...'` with `''` escapes), or `-1` if absent.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = off` (`-1` or `0..len-1`).
- Edge cases: `""` -> `-1`; `"SELECT ?"` -> `7`; `"WHERE a='?' AND b=?"` -> `18`; `"WHERE a='it''s?' AND b=?"` -> `23`; `"WHERE a='?'"` -> `-1`.
