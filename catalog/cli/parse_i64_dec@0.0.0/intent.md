# cli/parse_i64_dec@0.0.0

## x86_64

Strictly parse a signed 64-bit CLI decimal argument `[arg, arg + len)` accepting an optional `'+'` or `'-'` sign and `1+` digits `'0'..'9'`, covering exact `[INT64_MIN, INT64_MAX]`. Status: `0` OK, `1` empty/sign-only, `2` invalid digit, `3` overflow (`val = 0` on error).

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = val` (signed i64), `rdx = status` (`0..3`).
- Edge cases: `""` -> `(0, 1)`; `"-"` -> `(0, 1)`; `"-0"` -> `(0, 0)`; `"+42"` -> `(42, 0)`; `"9223372036854775807"` -> `(INT64_MAX, 0)`; `"-9223372036854775808"` -> `(INT64_MIN, 0)`; `"9223372036854775808"` -> `(0, 3)`; `"-9223372036854775809"` -> `(0, 3)`.

## arm64

Strictly parse a signed 64-bit CLI decimal argument `[arg, arg + len)` accepting an optional `'+'` or `'-'` sign and `1+` digits `'0'..'9'`, covering exact `[INT64_MIN, INT64_MAX]`. Status: `0` OK, `1` empty/sign-only, `2` invalid digit, `3` overflow (`val = 0` on error).

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = val` (signed i64), `x1 = status` (`0..3`).
- Edge cases: `""` -> `(0, 1)`; `"-"` -> `(0, 1)`; `"-0"` -> `(0, 0)`; `"+42"` -> `(42, 0)`; `"9223372036854775807"` -> `(INT64_MAX, 0)`; `"-9223372036854775808"` -> `(INT64_MIN, 0)`; `"9223372036854775808"` -> `(0, 3)`; `"-9223372036854775809"` -> `(0, 3)`.
