# img/row_dirty_mask64@0.0.0

Compares two read-only RGBA byte spans of `nbytes` bytes (`0 <= nbytes <= 4096`) and returns a 64-bit damage mask for a frame compositor.

`limit = nbytes & ~15`. Every 16-byte block at offset `i = 0, 16, ..., limit - 16` is compared with Advanced SIMD; when any of the 16 bytes differs, bit `i >> 6` is set in the result. A set bit covers one 64-byte segment: 16 RGBA pixels, one H.264 macroblock column, and 4096 bytes across all 64 bits. Bytes past `limit` are never read and never set a bit.
