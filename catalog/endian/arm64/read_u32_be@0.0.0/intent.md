# endian-arm64/read_u32_be@0.0.0

Reads an unaligned unsigned 32-bit big-endian integer from a caller-owned readable buffer of at least 4 bytes.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Accepts arbitrary 1-byte alignment in any readable memory region.
