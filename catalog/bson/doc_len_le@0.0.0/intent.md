# bson/doc_len_le@0.0.0

Decode BSON document 32-bit little-endian byte length.

Decodes the signed 32-bit little-endian document length at `buf[0..4]` when `len >= 5` and `5 <= doc_len <= 0x7fffffff`, returning `0` on short buffers or invalid lengths.

## wasm32

Decode BSON LE int32 length at `buf[0..4]` when `len >= 5 && 5 <= d <= 0x7fffffff`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
