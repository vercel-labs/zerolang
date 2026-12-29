# path/depth@0.0.0

## x86_64

Compute the net lexical directory depth (`>= 0`) of a relative POSIX path `[path, path + len)` after resolving `.` and `..` segments, or return `-1` if empty, absolute, contains NUL (`0x00`), or ever traverses above depth `0`.

- ABI: `rdi = path` (readable, span `rsi`), `rsi = len` -> `rax = depth` (`-1` or `>= 0`).
- Edge cases: `""` -> `-1`; `"/a"` -> `-1`; `"."` -> `0`; `"a"` -> `1`; `"a/b/c"` -> `3`; `"a/b/../c"` -> `2`; `"a/.."` -> `0`; `".."` -> `-1`; `"a/../../b"` -> `-1`.

## arm64

Compute the net lexical directory depth (`>= 0`) of a relative POSIX path `[path, path + len)` after resolving `.` and `..` segments, or return `-1` if empty, absolute, contains NUL (`0x00`), or ever traverses above depth `0`.

- ABI: `x0 = path` (readable, span `x1`), `x1 = len` -> `x0 = depth` (`-1` or `>= 0`).
- Edge cases: `""` -> `-1`; `"/a"` -> `-1`; `"."` -> `0`; `"a"` -> `1`; `"a/b/c"` -> `3`; `"a/b/../c"` -> `2`; `"a/.."` -> `0`; `".."` -> `-1`; `"a/../../b"` -> `-1`.
