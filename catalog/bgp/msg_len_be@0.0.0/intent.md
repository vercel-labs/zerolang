# bgp/msg_len_be@0.0.0

Decode RFC 4271 BGP big-endian u16 message length.

Decodes the big-endian u16 BGP message length at `buf[16..18]` when `len >= 19` and `19 <= msg_len <= 4096`, returning `0` on short buffers or out-of-range lengths.

## wasm32

Decode BE u16 BGP length at `buf[16..18]` when `len >= 19` and `19 <= msg_len <= 4096`, else `0`.

- ABI: `(buf: i32, len: i32) -> result: i32`.
