# yaml/mapping_colon_off@0.0.0

## x86_64

Return the 0-based byte offset of the first unquoted YAML 1.2 §8.2.2 block mapping `':'` separator (followed by EOF, SP, HTAB, CR, or LF, ignoring `':'` inside `'...'` or `"..."` quoted spans and stopping at YAML 1.2 §6.6 comments beginning with unquoted `'#'` at column 0 or after SP/HTAB), or `-1` if none.

- ABI: `rdi = line` (readable, span `rsi`), `rsi = len` -> `rax = colon_off` (`-1` or `0..len-1`).
- Edge cases: `"key: val"` -> `3`; `"key:"` -> `3`; `"foo#bar: 1"` -> `7`; `"# key: val"`, `"plain # note: 1"`, `"http://a:80"`, `"a:b"` -> `-1`.

## arm64

Return the 0-based byte offset of the first unquoted YAML 1.2 §8.2.2 block mapping `':'` separator (followed by EOF, SP, HTAB, CR, or LF, ignoring `':'` inside `'...'` or `"..."` quoted spans and stopping at YAML 1.2 §6.6 comments beginning with unquoted `'#'` at column 0 or after SP/HTAB), or `-1` if none.

- ABI: `x0 = line` (readable, span `x1`), `x1 = len` -> `x0 = colon_off` (`-1` or `0..len-1`).
- Edge cases: `"key: val"` -> `3`; `"key:"` -> `3`; `"foo#bar: 1"` -> `7`; `"# key: val"`, `"plain # note: 1"`, `"http://a:80"`, `"a:b"` -> `-1`.
