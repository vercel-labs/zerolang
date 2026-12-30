# font/ttc_has_magic@0.0.0

Detect OpenType Font Collection (TTC) header magic.

Checks whether `buf[0..len)` is at least 12 bytes and begins with ASCII `ttcf` (`74 74 63 66`).

## wasm32

Return `1` if `len >= 12` and `buf[0..4] == "ttcf"`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
