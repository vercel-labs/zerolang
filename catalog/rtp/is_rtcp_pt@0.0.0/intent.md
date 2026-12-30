# rtp/is_rtcp_pt@0.0.0

Detect RFC 5761 RTCP packet type byte.

Returns `1` iff `pt` is in `200..204` (`200`=SR, `201`=RR, `202`=SDES, `203`=BYE, `204`=APP per RFC 3550 / RFC 5761), else `0`.

## wasm32

Return `1` if `200 <= pt <= 204`, else `0`.

- ABI: `(pt: i32) -> result: i32`.
