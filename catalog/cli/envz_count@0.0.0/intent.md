# cli/envz_count@0.0.0

## x86_64

Count the number of non-empty NUL-delimited entries in an `envz` / `/proc/self/environ` buffer `[envz, envz + len)`.

- ABI: `rdi = envz` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = count`.
- Edge cases: `""` -> `0`; `"\0\0"` -> `0`; `"A=1\0"` -> `1`; `"A=1\0B=2\0"` -> `2`; `"A=1\0\0B=2"` -> `2`; `"PATH=/bin"` -> `1`.

## arm64

Count the number of non-empty NUL-delimited entries in an `envz` / `/proc/self/environ` buffer `[envz, envz + len)`.

- ABI: `x0 = envz` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = count`.
- Edge cases: `""` -> `0`; `"\0\0"` -> `0`; `"A=1\0"` -> `1`; `"A=1\0B=2\0"` -> `2`; `"A=1\0\0B=2"` -> `2`; `"PATH=/bin"` -> `1`.
