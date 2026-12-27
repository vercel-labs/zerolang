# endian-arm64/write_u32_le@0.0.0

Writes an unaligned unsigned 32-bit little-endian integer into a caller-owned writable buffer of at least 4 bytes and returns 4 (bytes written).

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any writable memory region; writes only `dst[0..3]`.