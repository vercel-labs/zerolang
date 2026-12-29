# sh/var_name_valid@0.0.0

## x86_64

Return `1` if `[name, name + len)` is a valid POSIX §3.235 shell variable name (`^[A-Za-z_][A-Za-z0-9_]*$`), else `0`.

- ABI: `rdi = name` (readable, span `rsi`), `rsi = len` -> `rax = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"PATH"`, `"_foo_2"`, `"a"` -> `1`; `"1VAR"`, `"FOO-BAR"`, `"FOO=1"`, `"$VAR"` -> `0`.

## arm64

Return `1` if `[name, name + len)` is a valid POSIX §3.235 shell variable name (`^[A-Za-z_][A-Za-z0-9_]*$`), else `0`.

- ABI: `x0 = name` (readable, span `x1`), `x1 = len` -> `x0 = valid` (`0 | 1`).
- Edge cases: `""` -> `0`; `"PATH"`, `"_foo_2"`, `"a"` -> `1`; `"1VAR"`, `"FOO-BAR"`, `"FOO=1"`, `"$VAR"` -> `0`.
