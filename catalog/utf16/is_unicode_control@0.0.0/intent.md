# utf16/is_unicode_control@0.0.0

## x86_64

Return `1` if `cp` is in Unicode General Category `Cc` (`U+0000..U+001F` or `U+007F..U+009F`), else `0`.

- ABI: `rdi = cp` (`u32`) -> `rax = ctrl` (`0 | 1`).

## arm64

Return `1` if `cp` is in Unicode General Category `Cc` (`U+0000..U+001F` or `U+007F..U+009F`), else `0`.

- ABI: `x0 = cp` (`u32`) -> `x0 = ctrl` (`0 | 1`).

## wasm32

Return `1` if `cp` is in Unicode General Category `Cc` (`U+0000..U+001F` or `U+007F..U+009F`), else `0`.

- ABI: `(cp: i32) -> ctrl: i32` (`0 | 1`).
