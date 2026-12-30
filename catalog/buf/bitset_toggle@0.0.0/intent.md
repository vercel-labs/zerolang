# buf/bitset_toggle@0.0.0

Toggles (flips) bit `bit_idx` (LSB-first) in writable byte bitset `bits[0..len)` (`len <= 4096`), returning `0` on success or `-22` (`-EINVAL`) if `(bit_idx >> 3) >= len`.

- Straight-line, 0 stack bytes, 0 callee-saved registers modified.
- Identical semantics across `x86_64`, `arm64`, and `wasm32`.
