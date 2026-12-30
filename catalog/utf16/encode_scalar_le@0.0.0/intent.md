# utf16/encode_scalar_le@0.0.0

## x86_64

Encode Unicode scalar `cp` (`u32`) into UTF-16LE bytes at `dst[0..cap-1]`. Returns `2` (BMP) or `4` (supplementary), or `-1` leaving `dst` unchanged on invalid scalar or insufficient `cap`.

- ABI: `rdi = dst` (writable, span `rsi`), `rsi = cap` (`0..65536`), `rdx = cp` (`u32`) -> `rax = written` (`-1 | 2 | 4`).

## arm64

- ABI: `x0 = dst`, `x1 = cap`, `x2 = cp` -> `x0 = written` (`-1 | 2 | 4`).

## wasm32

- ABI: `(dst: i32, cap: i32, cp: i32) -> written: i32` (`-1 | 2 | 4`).
