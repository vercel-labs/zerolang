# path/normalize_slashes@0.0.0

Copy `src[0..len)` into disjoint writable `dst[0..len)` collapsing consecutive `'/'` runs to a single `'/'` and stripping trailing `'/'` (preserving root `"/"`), leaving bytes past `out_len` untouched.

- ABI: `rdi = dst` (writable, span `rdx`), `rsi = src` (readable, span `rdx`, disjoint from `rdi`), `rdx = len` (`0..profile.max_input_bytes`) -> `rax = out_len`.
- Edge cases: `""` -> `""` (`0`); `"///"` -> `"/"` (`1`); `"/a//b///c//"` -> `"/a/b/c"` (`6`); `"a//b/"` -> `"a/b"` (`3`); `"///foo"` -> `"/foo"` (`4`).
