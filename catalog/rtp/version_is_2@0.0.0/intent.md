# rtp/version_is_2@0.0.0

Detect RFC 3550 RTP/RTCP version 2 header first byte.

Returns `1` iff `(b0 & 0xc0) == 0x80` (2-bit version field == 2 per RFC 3550 §5.1), else `0`.

## wasm32

Return `1` if `(b0 & 0xc0) == 0x80`, else `0`.

- ABI: `(b0: i32) -> result: i32`.
