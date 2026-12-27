# time-arm64/unix_from_days_hms@0.0.0

Computes signed 64-bit Unix epoch seconds `days * 86400 + hour * 3600 + minute * 60 + second` from two's-complement days since `1970-01-01` and `(hour, minute, second)` (`0..23`, `0..59`, `0..60`).

- Zero stack bytes, zero callee-saved registers modified, pure straight-line arithmetic.
