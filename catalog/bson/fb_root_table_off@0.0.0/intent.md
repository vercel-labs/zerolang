# bson/fb_root_table_off@0.0.0

## x86_64

Decode and bounds-check a FlatBuffers root table LE `u32` offset at `buf[0..4]`: returns `off` when `len >= 8`, `4 <= off <= 0x7fffffff`, and `off + 4 <= len`, else `0`.

- ABI: `rdi = buf`, `rsi = len` (`0..65536`) -> `rax = off` (`0..2147483647`).

## arm64

- ABI: `x0 = buf`, `x1 = len` -> `x0 = off`.

## wasm32

- ABI: `(buf: i32, len: i32) -> off: i32`.
