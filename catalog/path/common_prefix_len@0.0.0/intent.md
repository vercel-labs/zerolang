# path/common_prefix_len@0.0.0

## x86_64

Return the byte length of the longest directory-boundary-aligned common path prefix of `a[0..len)` and `b[0..len)` (returns `len` on exact match, `1` when only root `'/'` matches, `0` when no leading component matches).

- ABI: `rdi = a`, `rsi = b` (both readable, span `rdx`), `rdx = len` (`0..profile.max_input_bytes`) -> `rax = prefix_len` (`0..len`).
- Edge cases: `""`, `""` -> `0`; `"foo"`, `"bar"` -> `0`; `"/foo1"`, `"/foo2"` -> `1`; `"/usr/bin"`, `"/usr/lib"` -> `4`; `"a/b/c"`, `"a/b/d"` -> `3`; `"/a/b"`, `"/a/b"` -> `4`.

## arm64

Return the byte length of the longest directory-boundary-aligned common path prefix of `a[0..len)` and `b[0..len)` (returns `len` on exact match, `1` when only root `'/'` matches, `0` when no leading component matches).

- ABI: `x0 = a`, `x1 = b` (both readable, span `x2`), `x2 = len` (`0..profile.max_input_bytes`) -> `x0 = prefix_len` (`0..len`).
- Edge cases: `""`, `""` -> `0`; `"foo"`, `"bar"` -> `0`; `"/foo1"`, `"/foo2"` -> `1`; `"/usr/bin"`, `"/usr/lib"` -> `4`; `"a/b/c"`, `"a/b/d"` -> `3`; `"/a/b"`, `"/a/b"` -> `4`.
