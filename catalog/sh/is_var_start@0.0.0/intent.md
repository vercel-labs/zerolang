# sh/is_var_start@0.0.0

## x86_64

Return `1` if `ch` (`0..255`) can start a POSIX §3.235 shell variable name (`[A-Za-z_]`), else `0`.

- ABI: `rdi = ch` (`0..255`) -> `rax = valid` (`0 | 1`).

## arm64

Return `1` iff `ch` is in `[A-Za-z_]`, else `0`.

- ABI: `x0 = ch` (`0..255`) -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` iff `ch` is in `[A-Za-z_]`, else `0`.
