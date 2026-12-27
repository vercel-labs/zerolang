# endian-arm64/read_u16_le@0.0.0

Reads an unaligned unsigned 16-bit little-endian integer from a caller-owned readable buffer of at least 2 bytes.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any readable memory region.
