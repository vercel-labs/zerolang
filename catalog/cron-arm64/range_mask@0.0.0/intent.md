# cron-arm64/range_mask@0.0.0

Builds a 64-bit cron field bitmask for a stepped inclusive range `lo-hi/step` (`lo, hi` in `0..63`, `step` in `1..63`), returning `0` if `lo > hi`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
