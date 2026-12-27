# uuid-arm64/v7_set_timestamp_ms@0.0.0

Writes a 48-bit Unix epoch millisecond timestamp big-endian into bytes `0..5` of a 16-byte writable RFC 9562 UUIDv7 buffer, preserving bytes `6..15`.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in writable memory regions (`[scratch, arena, framebuf, stack]`).
