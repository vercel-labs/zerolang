# time/is_leap_year

Return `1` if the unsigned 32-bit proleptic Gregorian year in `edi` is a leap year (`(year % 4 == 0 && year % 100 != 0) || year % 400 == 0`), or `0` otherwise.
