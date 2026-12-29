# math-arm64/bit_extract_u64@0.0.0

Extracts `width` bits (`1..64`) starting at bit `start` (`0..63`) from `x` (`(x >>> start) & ((1 << width) - 1)`), returning `0` on out-of-range `start` or `width`.

- Straight-line pure leaf, 0 stack bytes, 0 callee-saved registers modified.
