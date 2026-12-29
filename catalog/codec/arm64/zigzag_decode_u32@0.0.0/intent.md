# codec-arm64/zigzag_decode_u32@0.0.0

ZigZag-decodes an unsigned 32-bit integer `u` (`((u >>> 1) ^ -(u & 1)) >>> 0`) into a two's-complement 32-bit pattern zero-extended to 64 bits.

- Straight-line pure leaf, 0 stack bytes, 0 callee-saved registers modified.
