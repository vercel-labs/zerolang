# path/strip_trailing_slashes@0.0.0

## x86_64

Return the byte length of `[path, path + len)` after removing trailing `'/'` (`0x2F`) bytes, preserving an all-slash root path as length `1`.

- ABI: `rdi = path` (read-only span, align 1), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = trimmed_len` (trimmed byte length in `0..len` (preserving root `"/"` as `1`)).
- Edge cases: `""` -> `0`; `"/"` -> `1`; `"///"` -> `1`; `"a"` -> `1`; `"a///"` -> `1`; `"/a/"` -> `2`; `"/a//b///"` -> `5`.

## arm64

Return the byte length of `[path, path + len)` after removing trailing `'/'` (`0x2F`) bytes, preserving an all-slash root path as length `1`.

- ABI: `x0 = path` (read-only span, align 1), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = trimmed_len` (trimmed byte length in `0..len` (preserving root `"/"` as `1`)).
- Edge cases: `""` -> `0`; `"/"` -> `1`; `"///"` -> `1`; `"a"` -> `1`; `"a///"` -> `1`; `"/a/"` -> `2`; `"/a//b///"` -> `5`.
