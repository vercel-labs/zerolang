# pb/sint32_zigzag_dec@0.0.0

Decode a Protocol Buffers `sint32` ZigZag-encoded unsigned 32-bit integer `z` via `(z >>u 1) ^ (0 - (z & 1))`, returning the 32-bit two's-complement bit pattern zero-extended to `u64` (`0->0, 1->0xffffffff (-1), 2->1, 3->0xfffffffe (-2)`).

Pure leaf, 0 stack bytes.
