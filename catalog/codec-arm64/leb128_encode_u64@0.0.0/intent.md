# codec-arm64/leb128_encode_u64@0.0.0

Encodes an unsigned 64-bit integer as canonical unsigned LEB128 / Protobuf varint into writable 10-byte buffer `dst[0..10)`, returning the number of bytes written (`1..10`).

- 0 stack bytes, 0 callee-saved registers modified, table-free.
