# hash-arm64/fletcher32_u8@0.0.0

Computes the byte-granularity Fletcher-32 checksum `(s2 << 16) | s1` (mod `65535`, branch-subtract without division) over `buf[0..len)` (`len <= 4096`), returning `0..4294967295`.

- Pure leaf, 0 stack bytes, 0 callee-saved registers modified.
