# compress-arm64/lz77_match_len@0.0.0

Compute the longest common byte-prefix length (`0..max_len`) between `[a, a + max_len)` and `[b, b + max_len)` (supporting overlapping LZ77 sliding-window spans).

- ABI: AAPCS64 `zerolang-leaf-arm64-v1` (`x0` = `a`, `x1` = `b`, `x2` = `max_len` -> `x0` = `match_len`).
- Clobbers `x0..x7` and flags; preserves `x8..x30` and `sp`.
- Code size: 52 bytes.
- Parity counterpart of `compress/lz77_match_len@0.0.0`.
