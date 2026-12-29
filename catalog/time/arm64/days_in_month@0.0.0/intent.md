# time-arm64/days_in_month@0.0.0

Returns the number of days in a Gregorian calendar month (`28..31`), or `0` if `month` is outside `1..12`.

- Pure, straight-line, zero stack bytes, zero callee-saved registers modified.
- Applies full proleptic Gregorian leap-year rules (`year % 4 == 0 && (year % 100 != 0 || year % 400 == 0)`) for February.
