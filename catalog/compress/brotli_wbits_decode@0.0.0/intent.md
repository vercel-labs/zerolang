# brotli_wbits_decode@0.0.0

Decode the RFC 7932 §9.1 Brotli stream header `WBITS` variable-length bit prefix (`1`, `4`, or `7` bits) from the first stream byte `b0` (`0..255`). Returns packed `(consumed_bits << 8) | wbits` (`wbits` in `10..24`), or `-1` on the reserved 7-bit prefix `0b0010001` (`(b0 & 0x7f) == 0x11`).
