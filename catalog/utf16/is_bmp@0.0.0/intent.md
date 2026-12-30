# utf16/is_bmp@0.0.0

## x86_64

Return `1` if `cp` is a valid Basic Multilingual Plane Unicode scalar (`0..0xd7ff` or `0xe000..0xffff`), else `0`.

- ABI: `rdi = cp` (`u32`) -> `rax = valid` (`0 | 1`).

## arm64

Return `1` if `cp` is a valid Basic Multilingual Plane Unicode scalar (`0..0xd7ff` or `0xe000..0xffff`), else `0`.

- ABI: `x0 = cp` (`u32`) -> `x0 = valid` (`0 | 1`).

## wasm32

Return `1` if `cp` is a valid Basic Multilingual Plane Unicode scalar (`0..0xd7ff` or `0xe000..0xffff`), else `0`.

- ABI: `(cp: i32) -> valid: i32` (`0 | 1`).
