# path/search_list_count@0.0.0

## x86_64

Count entries in a POSIX `PATH`-style colon-delimited search path list `[list, list + len)` (`0` if empty, else `1 + number of ':' bytes`).

- ABI: `rdi = list` (readable, span `rsi`), `rsi = len` -> `rax = count`.
- Edge cases: `""` -> `0`; `"/bin"` -> `1`; `"/usr/bin:/bin"` -> `2`; `":/bin"` -> `2`; `"/a::/b"` -> `3`; `":"` -> `2`.

## arm64

Count entries in a POSIX `PATH`-style colon-delimited search path list `[list, list + len)` (`0` if empty, else `1 + number of ':' bytes`).

- ABI: `x0 = list` (readable, span `x1`), `x1 = len` -> `x0 = count`.
- Edge cases: `""` -> `0`; `"/bin"` -> `1`; `"/usr/bin:/bin"` -> `2`; `":/bin"` -> `2`; `"/a::/b"` -> `3`; `":"` -> `2`.
