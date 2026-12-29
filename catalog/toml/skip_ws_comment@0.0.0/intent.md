# toml/skip_ws_comment@0.0.0

## x86_64

Skip leading TOML v1.0.0 horizontal whitespace (`' '`, `'\t'`) and any following `'#'` comment body up to (but not including) `'\n'`, `'\r'`, or end of `[buf, buf + len)`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `"  \t key = 1"` -> `4`; `"  # comment\nnext"` -> `11`; `"# eof"` -> `5`; `"  \r\n"` -> `2`.

## arm64

Skip leading TOML v1.0.0 horizontal whitespace (`' '`, `'\t'`) and any following `'#'` comment body up to (but not including) `'\n'`, `'\r'`, or end of `[buf, buf + len)`.

- ABI: `x0 = buf` (readable, span `x1`), `x1 = len` -> `x0 = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `"  \t key = 1"` -> `4`; `"  # comment\nnext"` -> `11`; `"# eof"` -> `5`; `"  \r\n"` -> `2`.
