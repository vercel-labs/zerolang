# path/has_single_dot@0.0.0

## x86_64

Return `1` if POSIX path `[path, path + len)` contains a standalone `"./"` or `"."` component (`"."`, `"./a"`, `"a/."`, `"a/./b"`), else `0`.

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` -> `rax = has_dot` (`0 | 1`).
- Edge cases: `""` -> `0`; `"."` -> `1`; `"./a"` -> `1`; `"a/./b"` -> `1`; `"a/."` -> `1`; `".."` -> `0`; `".git"` -> `0`; `"a.b"` -> `0`.

## arm64

Return `1` if POSIX path `[path, path + len)` contains a standalone `"./"` or `"."` component (`"."`, `"./a"`, `"a/."`, `"a/./b"`), else `0`.

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` -> `x0 = has_dot` (`0 | 1`).
- Edge cases: `""` -> `0`; `"."` -> `1`; `"./a"` -> `1`; `"a/./b"` -> `1`; `"a/."` -> `1`; `".."` -> `0`; `".git"` -> `0`; `"a.b"` -> `0`.
