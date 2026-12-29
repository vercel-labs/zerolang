# toml/int_dec_valid@0.0.0

## x86_64

Return `1` if `[buf, buf + len)` is a valid TOML v1.0.0 decimal integer literal (optional `'+'`/`'-'` sign, no leading zeros on multi-digit integers, `'_'` separators only between digits), else `0`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `"0"`, `"+0"`, `"-0"`, `"1_000_000"`, `"-42"` -> `1`; `""`, `"+"`, `"00"`, `"01"`, `"-01"`, `"0_0"`, `"_1"`, `"1_"`, `"1__2"` -> `0`.

## arm64

Return `1` if `[buf, buf + len)` is a valid TOML v1.0.0 decimal integer literal (optional `'+'`/`'-'` sign, no leading zeros on multi-digit integers, `'_'` separators only between digits), else `0`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `"0"`, `"+0"`, `"-0"`, `"1_000_000"`, `"-42"` -> `1`; `""`, `"+"`, `"00"`, `"01"`, `"-01"`, `"0_0"`, `"_1"`, `"1_"`, `"1__2"` -> `0`.
