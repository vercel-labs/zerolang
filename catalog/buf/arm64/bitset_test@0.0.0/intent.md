# buf-arm64/bitset_test@0.0.0

Tests bit `bit_idx` (LSB-first within each byte) in byte bitset `bits[0..len)` (`len <= 4096`), returning `1` if set, `0` if clear, or `-22` (`-EINVAL`) if `(bit_idx >> 3) >= len`.

- 0 stack bytes, 0 callee-saved registers modified.
