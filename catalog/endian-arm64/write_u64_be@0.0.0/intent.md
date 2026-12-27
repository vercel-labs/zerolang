# endian-arm64/write_u64_be@0.0.0

Writes an unaligned unsigned 64-bit big-endian integer into a caller-owned writable buffer of at least 8 bytes and returns 8 (bytes written).

- Straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any writable memory region; writes only `dst[0..7]`.