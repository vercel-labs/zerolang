# cron-arm64/first_set@0.0.0

Finds the smallest enabled bit index (`0..63`) in a 64-bit cron field bitmask `mask`, returning `64` when `mask == 0`.

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
