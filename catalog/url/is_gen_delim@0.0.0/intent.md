# url/is_gen_delim@0.0.0

## x86_64

Return `1` if byte `ch` (`0..255`) is an RFC 3986 §2.2 `gen-delim` character (`: / ? # [ ] @`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).
- Edge cases: `':'`, `'/'`, `'?'`, `'#'`, `'['`, `']'`, `'@'` -> `1`; `'&'`, `'='`, `'\'`, `'a'` -> `0`.

## arm64

Return `1` if byte `ch` (`0..255`) is an RFC 3986 §2.2 `gen-delim` character (`: / ? # [ ] @`), else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).
- Edge cases: `':'`, `'/'`, `'?'`, `'#'`, `'['`, `']'`, `'@'` -> `1`; `'&'`, `'='`, `'\'`, `'a'` -> `0`.
