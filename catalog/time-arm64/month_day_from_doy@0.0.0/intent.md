# time-arm64/month_day_from_doy@0.0.0

Converts a leap-year flag (`0..1`) and 1-based ordinal day of year (`1..366`) into packed `(month << 8) | day`, returning `0` on out-of-range `doy`.

- Straight-line, zero stack bytes, zero callee-saved registers modified.
