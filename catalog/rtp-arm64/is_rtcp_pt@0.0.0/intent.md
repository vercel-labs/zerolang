# rtp-arm64/is_rtcp_pt@0.0.0

Detect RFC 5761 RTCP packet type byte.

Returns `1` iff `pt` is in `200..204` (`200`=SR, `201`=RR, `202`=SDES, `203`=BYE, `204`=APP per RFC 3550 / RFC 5761), else `0`.
