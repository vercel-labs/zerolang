# time-arm64/day_of_year@0.0.0

Computes the 1-based ordinal day of the proleptic Gregorian year (`1..366`), returning `0` if `(year, month, day)` is not a valid calendar date.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Validates `month` in `1..12` and `day` in `1..days_in_month(year, month)` before computing the ordinal day.
