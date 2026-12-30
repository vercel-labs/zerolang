# rtp/ebml_has_magic@0.0.0

Detect RFC 8794 Matroska / WebM EBML header element ID.

Checks whether `buf[0..len)` is at least 4 bytes and begins with the EBML header element ID `1a 45 df a3`.

## wasm32

Return `1` if `len >= 4` and `buf[0..4] == 1a 45 df a3`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
