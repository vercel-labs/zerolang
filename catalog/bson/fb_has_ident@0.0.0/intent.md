# bson/fb_has_ident@0.0.0

Validate FlatBuffers 4-byte ASCII file identifier at offset 4.

Checks whether `buf[0..len)` is at least 8 bytes and `buf[4..8]` consists of 4 printable non-space ASCII bytes (`0x21..0x7e`).

## wasm32

Check `len >= 8` and `buf[4..8]` are printable non-space ASCII (`0x21..0x7e`).

- ABI: `(buf: i32, len: i32) -> result: i32`.
