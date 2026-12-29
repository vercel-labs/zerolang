# endian-arm64/read_u24_be@0.0.0

Reads an unaligned 3-byte big-endian unsigned 24-bit integer from `src[0..3)` (`(src[0] << 16) | (src[1] << 8) | src[2]`), returning `0..16777215`.

- Straight-line, branchless, 0 stack bytes, 0 callee-saved registers modified.
