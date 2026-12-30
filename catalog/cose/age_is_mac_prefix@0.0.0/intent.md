# cose/age_is_mac_prefix@0.0.0

## x86_64

Return `1` if `len >= 4` and `buf[0..4]` equals the age v1 header MAC line prefix `"--- "` (`2d 2d 2d 20`), else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = result`.

## wasm32

- ABI: `(buf: i32, len: i32) -> result: i32`.
