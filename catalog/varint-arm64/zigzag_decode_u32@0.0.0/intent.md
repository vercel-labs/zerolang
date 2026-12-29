# varint-arm64/zigzag_decode_u32@0.0.0

ZigZag-decode an unsigned 32-bit integer to a signed 32-bit bit pattern.

Inverts ZigZag32 encoding: `(z >>> 1) ^ -(z & 1)` (`0->0, 1->0xffffffff(-1), 2->1, 3->0xfffffffe(-2), ...`).
