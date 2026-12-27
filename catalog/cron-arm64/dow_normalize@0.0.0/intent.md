# cron-arm64/dow_normalize@0.0.0

Normalizes a 64-bit POSIX cron day-of-week bitmask by folding bit 7 (Sunday=7) into bit 0 (Sunday=0) and masking to bits `0..6` (`0..127`).

- Zero stack bytes, zero callee-saved registers modified, arbitrary 1-byte alignment.
