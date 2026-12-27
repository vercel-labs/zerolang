# buf-arm64/bitset_clear@0.0.0

Clears bit `bit_idx` (LSB-first) in writable byte bitset `bits[0..len)` (`len <= 4096`), returning `0` on success or `-22` (`-EINVAL`) if `(bit_idx >> 3) >= len`.

- 0 stack bytes, 0 callee-saved registers modified.
