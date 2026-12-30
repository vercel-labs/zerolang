# utf16/is_private_use@0.0.0

## x86_64

Return `1` if `cp` lies in a Unicode Private Use Area (`U+E000..U+F8FF`, `U+F0000..U+FFFFD`, `U+100000..U+10FFFD`), else `0`.

- ABI: `rdi = cp` (`u32`) -> `rax = pua` (`0 | 1`).

## arm64

- ABI: `x0 = cp` (`u32`) -> `x0 = pua` (`0 | 1`).

## wasm32

- ABI: `(cp: i32) -> pua: i32` (`0 | 1`).
