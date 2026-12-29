# path/count_components@0.0.0

## x86_64

Return the number of non-empty `'/'`-delimited path components in `[path, path + len)`.

- ABI: `rdi = path` (read-only span, align 1), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = count` (number of non-empty path components in `0..len`).
- Edge cases: `""` -> `0`; `"/"` -> `0`; `"///"` -> `0`; `"a"` -> `1`; `"/a/"` -> `1`; `"a/b"` -> `2`; `"//a///b//c//"` -> `3`.

## arm64

Return the number of non-empty `'/'`-delimited path components in `[path, path + len)`.

- ABI: `x0 = path` (read-only span, align 1), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = count` (number of non-empty path components in `0..len`).
- Edge cases: `""` -> `0`; `"/"` -> `0`; `"///"` -> `0`; `"a"` -> `1`; `"/a/"` -> `1`; `"a/b"` -> `2`; `"//a///b//c//"` -> `3`.
