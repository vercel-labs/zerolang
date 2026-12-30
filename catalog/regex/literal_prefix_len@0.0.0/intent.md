# regex/literal_prefix_len@0.0.0

## x86_64

Return the byte length (`0..len`) of the leading pure literal prefix in regex pattern `[pat, pat + len)`. Stops at the first of the 14 POSIX/PCRE metacharacters (`. ^ $ * + ? ( ) [ ] { } \ |`), and if the stopping metacharacter is `*`, `?`, or `{` with `i > 0`, backs up by 1 byte so the returned prefix is guaranteed to appear verbatim in any match of the branch.

- ABI: `rdi = pat` (readable, span `rsi`), `rsi = len` -> `rax = lit_len` (`0..len`).
- Edge cases: `""` -> `0`; `"hello"` -> `5`; `"foo.*bar"` -> `3`; `"foo+bar"` -> `3`; `"foo*bar"` -> `2`; `"foo?bar"` -> `2`; `"foo{0,2}"` -> `2`; `"a*"` -> `0`; `"^foo"` -> `0`.

## arm64

Return the byte length (`0..len`) of the leading pure literal prefix in regex pattern `[pat, pat + len)`.

- ABI: `x0 = pat` (readable, span `x1`), `x1 = len` -> `x0 = lit_len` (`0..len`).

## wasm32

Return the byte length (`0..len`) of the leading pure literal prefix in regex pattern `[pat, pat + len)`.

- ABI: `(pat: i32, len: i32) -> lit_len: i32` (`0..len`).
