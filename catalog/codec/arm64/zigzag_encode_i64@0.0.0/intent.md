# codec-arm64/zigzag_encode_i64@0.0.0

Encodes a 64-bit two’s-complement signed integer into an unsigned 64-bit Protobuf/CBOR ZigZag integer `((x << 1) ^ (x >> 63))`.

- 0 stack bytes, 0 callee-saved registers modified, table-free.
