# regex/is_meta@0.0.0

## x86_64

Return `1` if byte `ch` (`0..255`) is one of the 14 standard POSIX/PCRE regex metacharacters (`. ^ $ * + ? ( ) [ ] { } \ |`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = is_meta` (`0 | 1`).
- Edge cases: `'.'`, `'^'`, `'$'`, `'*'`, `'+'`, `'?'`, `'('`, `')'`, `'['`, `']'`, `'{'`, `'}'`, `'\\'`, `'|'` -> `1`; `'a'`, `'-'`, `'/'`, `'_'` -> `0`.

## arm64

Return `1` if byte `ch` (`0..255`) is one of the 14 standard POSIX/PCRE regex metacharacters (`. ^ $ * + ? ( ) [ ] { } \ |`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = is_meta` (`0 | 1`).
- Edge cases: `'.'`, `'^'`, `'$'`, `'*'`, `'+'`, `'?'`, `'('`, `')'`, `'['`, `']'`, `'{'`, `'}'`, `'\\'`, `'|'` -> `1`; `'a'`, `'-'`, `'/'`, `'_'` -> `0`.
