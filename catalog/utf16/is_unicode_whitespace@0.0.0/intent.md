# utf16/is_unicode_whitespace@0.0.0

## x86_64

Return `1` if `cp` has the Unicode 16.0 `White_Space=Yes` property (all 25 code points), else `0`.

- ABI: `rdi = cp` (`u32`) -> `rax = ws` (`0 | 1`).

## arm64

- ABI: `x0 = cp` (`u32`) -> `x0 = ws` (`0 | 1`).

## wasm32

- ABI: `(cp: i32) -> ws: i32` (`0 | 1`).
