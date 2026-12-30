# mpack/encode_bool@0.0.0

## x86_64

Encode MessagePack boolean (`0xc2` for `val == 0`, `0xc3` for `val != 0`) into `dst[0..cap-1]`; returns `1` on success, `0` if `cap < 1`.

- ABI: `rdi = dst` (writable, span `rsi`), `rsi = cap`, `rdx = val` -> `rax = written` (`0 | 1`).

## arm64

- ABI: `x0 = dst`, `x1 = cap`, `x2 = val` -> `x0 = written`.

## wasm32

- ABI: `(dst: i32, cap: i32, val: i32) -> written: i32`.
