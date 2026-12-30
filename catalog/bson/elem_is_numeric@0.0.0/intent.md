# bson/elem_is_numeric@0.0.0

Detect BSON v1.1 numeric element type tag.

Returns `1` iff BSON element type `t` is numeric (`0x01`=double, `0x10`=int32, `0x12`=int64, `0x13`=decimal128), else `0`.

## wasm32

Return `1` if `t` is BSON numeric (`0x01, 0x10, 0x12, 0x13`), else `0`.

- ABI: `(t: i32) -> result: i32`.
