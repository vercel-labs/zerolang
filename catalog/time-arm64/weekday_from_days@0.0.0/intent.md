# time-arm64/weekday_from_days@0.0.0

Computes the day of week (`0` = Sunday through `6` = Saturday) from signed days since `1970-01-01` (Thursday = `4`), using Euclidean modulo 7 over biased unsigned arithmetic.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Exact for all `days` in `[-1505000000, 1505000000]`.
