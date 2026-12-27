# time-arm64/days_from_civil@0.0.0

Converts a proleptic Gregorian civil date `(year, month, day)` to signed days since `1970-01-01` using Howard Hinnant's era-shifted civil-date arithmetic.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Exact for all `year` in `[0, 3999999]`, `month` in `[1, 12]`, `day` in `[1, 31]`.
