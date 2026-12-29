# regex/is_meta@0.0.0

Return `1` if byte `ch` (`0..255`) is one of the 14 standard POSIX/PCRE regex metacharacters (`. ^ $ * + ? ( ) [ ] { } \ |`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_meta` (`0 | 1`).
- Edge cases: `'.'`, `'^'`, `'$'`, `'*'`, `'+'`, `'?'`, `'('`, `')'`, `'['`, `']'`, `'{'`, `'}'`, `'\\'`, `'|'` -> `1`; `'a'`, `'-'`, `'/'`, `'_'` -> `0`.
