# path/search_list_next_off@0.0.0

## x86_64

Advance one entry in a POSIX `PATH`-style colon-delimited search path list `[list, list + len)`: return the byte offset immediately after the first `':'` (`0x3A`), or `len` if no colon appears.

- ABI: `rdi = list` (readable, span `rsi`), `rsi = len` -> `rax = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `":/bin"` -> `1`; `"/usr/bin:/bin"` -> `9`; `"/bin"` -> `4`; `"/bin:"` -> `5`.

## arm64

Advance one entry in a POSIX `PATH`-style colon-delimited search path list `[list, list + len)`: return the byte offset immediately after the first `':'` (`0x3A`), or `len` if no colon appears.

- ABI: `x0 = list` (readable, span `x1`), `x1 = len` -> `x0 = next_off` (`0..len`).
- Edge cases: `""` -> `0`; `":/bin"` -> `1`; `"/usr/bin:/bin"` -> `9`; `"/bin"` -> `4`; `"/bin:"` -> `5`.
