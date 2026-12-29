# path/ext_len@0.0.0

## x86_64

Return the byte length of the final path component's file extension including its leading `'.'` (`0x2E`) under POSIX/Go `filepath.Ext` semantics, or `0` if none exists.

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = ext_len`.
- Edge cases: `""` -> `0`; `".bashrc"` -> `0`; `"/etc/.env"` -> `0`; `"a.b/c"` -> `0`; `"a.tar.gz"` -> `3`; `"a/b."` -> `1`; `"a.txt/"` -> `0`.

## arm64

Return the byte length of the final path component's file extension including its leading `'.'` (`0x2E`) under POSIX/Go `filepath.Ext` semantics, or `0` if none exists.

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = ext_len`.
- Edge cases: `""` -> `0`; `".bashrc"` -> `0`; `"/etc/.env"` -> `0`; `"a.b/c"` -> `0`; `"a.tar.gz"` -> `3`; `"a/b."` -> `1`; `"a.txt/"` -> `0`.
