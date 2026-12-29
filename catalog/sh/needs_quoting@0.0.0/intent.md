# sh/needs_quoting@0.0.0

## x86_64

Return `1` if `len == 0` or `[arg, arg + len)` contains any byte outside the safe unquoted POSIX shell set `[A-Za-z0-9_@%+=:,./-]` (requiring quoting before shell interpolation), else `0`.

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = needs_quote` (`0 | 1`).
- Edge cases: `""` -> `1`; `"/usr/bin/env"`, `"key=val+1,2:a@b%"` -> `0`; `"a b"`, `"$HOME"`, `"a;b"`, `"*.txt"`, `"~user"` -> `1`.

## arm64

Return `1` if `len == 0` or `[arg, arg + len)` contains any byte outside the safe unquoted POSIX shell set `[A-Za-z0-9_@%+=:,./-]` (requiring quoting before shell interpolation), else `0`.

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = needs_quote` (`0 | 1`).
- Edge cases: `""` -> `1`; `"/usr/bin/env"`, `"key=val+1,2:a@b%"` -> `0`; `"a b"`, `"$HOME"`, `"a;b"`, `"*.txt"`, `"~user"` -> `1`.
