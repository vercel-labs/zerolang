# codec-arm64/zigzag_encode_i32@0.0.0

ZigZag-encodes a signed 32-bit integer `x` (`((x << 1) ^ (x >> 31)) >>> 0`, protobuf `sint32`), zero-extended to 64 bits.

- Straight-line pure leaf, 0 stack bytes, 0 callee-saved registers modified.
