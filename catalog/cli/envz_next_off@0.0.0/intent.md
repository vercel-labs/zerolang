# cli/envz_next_off@0.0.0

## x86_64

Advance one record in a NUL-delimited `envz` / `/proc/self/environ` block `[envz, envz + len)`: return the byte offset immediately after the first NUL (`0x00`), or `len` if no NUL is present.

- ABI: `rdi = envz` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `"\0"` -> `1`; `"A=1\0B=2\0"` -> `4`; `"A=1"` -> `3`.

## arm64

Advance one record in a NUL-delimited `envz` / `/proc/self/environ` block `[envz, envz + len)`: return the byte offset immediately after the first NUL (`0x00`), or `len` if no NUL is present.

- ABI: `x0 = envz` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `"\0"` -> `1`; `"A=1\0B=2\0"` -> `4`; `"A=1"` -> `3`.
