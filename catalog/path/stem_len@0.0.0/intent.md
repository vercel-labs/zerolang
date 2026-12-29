# path/stem_len@0.0.0

## x86_64

Return the byte length of `[path, path + len)` with the final component's extension stripped (`stem_len + ext_len == len`), leaving dotfiles and extensionless paths intact.

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = stem_len` (`0..len`).
- Edge cases: `""` -> `0`; `".bashrc"` -> `7`; `"a.b/c"` -> `5`; `"a.tar.gz"` -> `5`; `"/a/b.txt"` -> `4`; `"a/b."` -> `3`; `"a.txt/"` -> `6`.

## arm64

Return the byte length of `[path, path + len)` with the final component's extension stripped (`stem_len + ext_len == len`), leaving dotfiles and extensionless paths intact.

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = stem_len` (`0..len`).
- Edge cases: `""` -> `0`; `".bashrc"` -> `7`; `"a.b/c"` -> `5`; `"a.tar.gz"` -> `5`; `"/a/b.txt"` -> `4`; `"a/b."` -> `3`; `"a.txt/"` -> `6`.
