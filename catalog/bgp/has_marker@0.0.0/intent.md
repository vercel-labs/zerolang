# bgp/has_marker@0.0.0

Detect RFC 4271 BGP-4 16-byte all-0xff marker.

Checks whether `buf[0..len)` is at least 19 bytes and all 16 bytes `buf[0..16]` equal `0xff` per RFC 4271 §4.1.

## wasm32

Return `1` if `len >= 19` and `buf[0..16]` are all `0xff`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
