# varint-arm64/leb128_u32_peek_len@0.0.0

Peek byte length of a valid unsigned 32-bit LEB128 varint.

Scans `buf[0..len)` for a valid unsigned 32-bit LEB128 value (1..5 bytes, with 5th byte `<= 0x0f`), returning its byte length `1..5` or `0` on truncation or overflow.
