# path/rel_escapes@0.0.0

## x86_64

Return `1` if `[path, path + len)` is empty, absolute, contains NUL (`0x00`), or lexically escapes above depth `0` during POSIX relative-path resolution (`..` drops depth below `0`); else `0`.

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` (`0..profile.max_input_bytes`) -> `rax = escapes` (`0 | 1`).
- Edge cases: `""` -> `1`; `"/a"` -> `1`; `".."` -> `1`; `"a/../../b"` -> `1`; `"a/../b"` -> `0`; `"a/b/../.."` -> `0`; `"a/b/../../.."` -> `1`; `"."` -> `0`; `"a\0b"` -> `1`.

## arm64

Return `1` if `[path, path + len)` is empty, absolute, contains NUL (`0x00`), or lexically escapes above depth `0` during POSIX relative-path resolution (`..` drops depth below `0`); else `0`.

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` (`0..profile.max_input_bytes`) -> `x0 = escapes` (`0 | 1`).
- Edge cases: `""` -> `1`; `"/a"` -> `1`; `".."` -> `1`; `"a/../../b"` -> `1`; `"a/../b"` -> `0`; `"a/b/../.."` -> `0`; `"a/b/../../.."` -> `1`; `"."` -> `0`; `"a\0b"` -> `1`.
