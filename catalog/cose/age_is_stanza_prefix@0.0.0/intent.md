# cose/age_is_stanza_prefix@0.0.0

## x86_64

Return `1` if `len >= 3` and `buf[0..3]` equals the age v1 recipient stanza prefix `"-> "` (`2d 3e 20`), else `0`.

- ABI: `rdi = buf`, `rsi = len` -> `rax = result` (`0 | 1`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = result`.

## wasm32

- ABI: `(buf: i32, len: i32) -> result: i32`.
