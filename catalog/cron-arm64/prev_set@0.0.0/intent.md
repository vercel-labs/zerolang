# cron-arm64/prev_set@0.0.0

Finds the largest enabled bit index `<= start` (`start` in `0..63`) in a 64-bit cron field bitmask `mask`, returning `0..63` or `64` if no bit at or below `start` is set.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
