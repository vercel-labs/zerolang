# endian-arm64/read_u64_le@0.0.0

Reads an unaligned unsigned 64-bit little-endian integer from a caller-owned readable buffer of at least 8 bytes.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any readable memory region.
