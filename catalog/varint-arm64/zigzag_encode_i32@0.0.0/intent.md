# varint-arm64/zigzag_encode_i32@0.0.0

ZigZag-encode a 32-bit signed integer into an unsigned 32-bit integer.

Maps signed 32-bit two's-complement bit pattern `v` to unsigned 32-bit ZigZag value `((v << 1) ^ (v >>s 31))` (`0->0, -1->1, 1->2, -2->3, ...`).
