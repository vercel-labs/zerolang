# path/win_to_posix_slashes@0.0.0

## x86_64

Copy `src[0..len)` into disjoint writable `dst[0..len)` converting every Windows backslash `'\\'` (`0x5C`) to POSIX `'/'` (`0x2F`), returning `len`.

- ABI: `rdi = dst` (writable, span `rdx`), `rsi = src` (readable, span `rdx`, disjoint from `rdi`), `rdx = len` -> `rax = written` (`len`).
- Edge cases: `""` -> `""` (`0`); `"a\\b\\c"` -> `"a/b/c"` (`5`); `"C:\\Users\\me"` -> `"C:/Users/me"` (`11`); `"already/posix"` -> `"already/posix"` (`13`).

## arm64

Copy `src[0..len)` into disjoint writable `dst[0..len)` converting every Windows backslash `'\\'` (`0x5C`) to POSIX `'/'` (`0x2F`), returning `len`.

- ABI: `x0 = dst` (writable, span `x2`), `x1 = src` (readable, span `x2`, disjoint from `x0`), `x2 = len` -> `x0 = written` (`len`).
- Edge cases: `""` -> `""` (`0`); `"a\\b\\c"` -> `"a/b/c"` (`5`); `"C:\\Users\\me"` -> `"C:/Users/me"` (`11`); `"already/posix"` -> `"already/posix"` (`13`).
