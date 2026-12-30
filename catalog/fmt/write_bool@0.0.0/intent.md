# fmt/write_bool@0.0.0

## x86_64

Format boolean `val` (`0` -> `"false"`, non-zero -> `"true"`) into `dst[0..cap-1]`. Returns bytes written (`4` or `5`), or `-1` without modifying `dst` if `cap` is insufficient.

- ABI: `rdi = dst` (writable, span `rsi`), `rsi = cap` (`0..65536`), `rdx = val` (`u64`) -> `rax = written` (`-1 | 4 | 5`).
- Edge cases: `val=1, cap>=4` writes `"true"` and returns `4`; `val=0, cap>=5` writes `"false"` and returns `5`; `val=1, cap=3` or `val=0, cap=4` returns `-1` leaving `dst` untouched.

## arm64

Format boolean `val` (`0` -> `"false"`, non-zero -> `"true"`) into `dst[0..cap-1]`. Returns bytes written (`4` or `5`), or `-1` without modifying `dst` if `cap` is insufficient.

- ABI: `x0 = dst` (writable, span `x1`), `x1 = cap` (`0..65536`), `x2 = val` (`u64`) -> `x0 = written` (`-1 | 4 | 5`).
- Edge cases: `val=1, cap>=4` writes `"true"` and returns `4`; `val=0, cap>=5` writes `"false"` and returns `5`; `val=1, cap=3` or `val=0, cap=4` returns `-1` leaving `dst` untouched.

## wasm32

Format boolean `val` (`0` -> `"false"`, non-zero -> `"true"`) into linear memory `dst[0..cap-1]`. Returns bytes written (`4` or `5`), or `-1` without modifying `dst` if `cap` is insufficient.

- ABI: `(dst: i32, cap: i32, val: i32) -> written: i32` (`-1 | 4 | 5`).
- Edge cases: `val=1, cap>=4` writes `"true"` and returns `4`; `val=0, cap>=5` writes `"false"` and returns `5`; `val=1, cap=3` or `val=0, cap=4` returns `-1` leaving `dst` untouched.
