# endian-arm64/write_u16_le@0.0.0

Writes an unaligned unsigned 16-bit little-endian integer into a caller-owned writable buffer of at least 2 bytes and returns 2 (bytes written).

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any writable memory region; writes only `dst[0..1]`.