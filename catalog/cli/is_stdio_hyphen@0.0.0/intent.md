# cli/is_stdio_hyphen@0.0.0

## x86_64

Return `1` if `[arg, arg + len)` is the POSIX stdin/stdout single-hyphen token `"-"` (`len == 1` and `arg[0] == '-'`), else `0`.

- ABI: `rdi = arg` (readable, span `rsi`), `rsi = len` -> `rax = is_stdio` (`0 | 1`).
- Edge cases: `"-"` -> `1`; `""` -> `0`; `"--"` -> `0`; `"-a"` -> `0`; `"a"` -> `0`.

## arm64

Return `1` if `[arg, arg + len)` is the POSIX stdin/stdout single-hyphen token `"-"` (`len == 1` and `arg[0] == '-'`), else `0`.

- ABI: `x0 = arg` (readable, span `x1`), `x1 = len` -> `x0 = is_stdio` (`0 | 1`).
- Edge cases: `"-"` -> `1`; `""` -> `0`; `"--"` -> `0`; `"-a"` -> `0`; `"a"` -> `0`.
