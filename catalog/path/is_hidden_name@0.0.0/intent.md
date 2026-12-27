# path/is_hidden_name@0.0.0

Return `1` if the final non-slash component of `[path, path + len)` (ignoring trailing `'/'`) is a POSIX hidden dotfile (begins with `'.'` and is neither `"."` nor `".."`), else `0`.

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` -> `rax = hidden` (`0 | 1`).
- Edge cases: `""` -> `0`; `"."` -> `0`; `".."` -> `0`; `"..."` -> `1`; `".bashrc"` -> `1`; `"/etc/.env/"` -> `1`; `"/.git/config"` -> `0`; `"a/..hidden"` -> `1`.
