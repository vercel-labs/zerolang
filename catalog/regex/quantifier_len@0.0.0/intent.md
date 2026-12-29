# regex/quantifier_len@0.0.0

## x86_64

Return the byte length (`0..len`) of a leading regex quantifier (`*`, `+`, `?`, `{m}`, `{m,}`, or `{m,n}`, plus optional lazy `?` or possessive `+` modifier) starting at `buf[0]`, or `0` if invalid.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = q_len` (`0..len`).
- Edge cases: `"*"` -> `1`; `"*?x"` -> `2`; `"++"` -> `2`; `"{3}"` -> `3`; `"{2,5}?"` -> `6`; `"{3,}+"` -> `5`; `"{}"`, `"{,3}"`, `"{1,2,3}"`, `"{1"` -> `0`.

## arm64

Return the byte length (`0..len`) of a leading regex quantifier (`*`, `+`, `?`, `{m}`, `{m,}`, or `{m,n}`, plus optional lazy `?` or possessive `+` modifier) starting at `buf[0]`, or `0` if invalid.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = q_len` (`0..len`).
- Edge cases: `"*"` -> `1`; `"*?x"` -> `2`; `"++"` -> `2`; `"{3}"` -> `3`; `"{2,5}?"` -> `6`; `"{3,}+"` -> `5`; `"{}"`, `"{,3}"`, `"{1,2,3}"`, `"{1"` -> `0`.
