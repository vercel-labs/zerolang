# mpack/decode_bool@0.0.0

## x86_64

Decode MessagePack boolean at `buf[0..len-1]`: `0xc2`->`0`, `0xc3`->`1`, else `-1`.

- ABI: `rdi = buf` (readable, span `rsi`), `rsi = len` -> `rax = val` (`-1 | 0 | 1`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = val`.

## wasm32

- ABI: `(buf: i32, len: i32) -> val: i32`.
